// arcella-broker/src/broker_core/transport/ipc/writer.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

//! Generic Writer actor: the single serialization point of the outgoing direction (L2 §13.2).
//! 
//! Shared between the server and the client. Handles control commands (Ack/Drop/Pong), 
//! CreditGrant refresh, retransmission timers, raw frames, and egress Data.

use bytes::Bytes;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWrite;
use tokio::task::yield_now;
use tokio::time::{MissedTickBehavior, interval};
use tokio_util::sync::CancellationToken;

use crate::broker_core::l2::{AckAction, AckCoalescer};
use crate::broker_core::security::SessionContext;
use crate::broker_core::transport::{
    ControlRx, ControlCommand, CreditCoalescer, EgressRx, EgressCommand,
    EndpointWriterExt, IPCEndpointWriter, Receiver, TransportError, build_pong_frame,
};
use crate::protocol::{
    payloads::CreditGrantPayload, Frame, ProtocolError,
    create_ack_frame, create_cumulative_ack_frame, create_drop_frame, Message,
};

/// The single writer task for the outgoing direction (L2 §13.2).
pub async fn writer_actor<S, C>(
    mut writer: IPCEndpointWriter<S>,
    mut ctrl_rx: ControlRx,
    mut raw_frame_rx: Receiver<Frame>,
    mut egress_rx: EgressRx,
    session_ctx: Arc<C>,
    connection_token: CancellationToken,
    coalescer: Arc<CreditCoalescer>,
    max_retransmit_attempts: u32,
) -> Result<(), TransportError>
where
    S: AsyncWrite + Unpin + Send + 'static,
    C: SessionContext,
{
    let session_id = session_ctx.session_id();

    // === Periodic timers (§8.5 refresh, §13.6 retransmission) ===
    let ack_timeout = Duration::from_millis(session_ctx.limits().ack_timeout_ms as u64);
    let refresh_period = Duration::from_millis(session_ctx.limits().credit_refresh_interval_ms as u64);
    let retransmit_check_period = ack_timeout / 4;

    let mut refresh_interval = interval(refresh_period);
    refresh_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let mut retransmit_interval = interval(retransmit_check_period);
    retransmit_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let mut ack_coalescer = AckCoalescer::with_window(session_ctx.limits().hot_credit);
    let mut ack_flush_interval = interval(ack_coalescer.flush_interval());
    ack_flush_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let mut ack_batch: Vec<ControlCommand> = Vec::with_capacity(8);

    // Consume the first immediate tick
    refresh_interval.tick().await;
    retransmit_interval.tick().await;
    ack_flush_interval.tick().await;

    let mut last_published_hot: u64 = 0;
    let mut last_published_cold: u64 = 0;

    // Backpressure state: holds a command that couldn't be sent due to full buffer / no credits.
    let mut pending_egress: Option<(Bytes, Vec<Message>)> = None;
    
    // Channel liveness flags to prevent busy-spin on closed channels (F3 fix).
    let mut egress_closed = false;
    let mut raw_closed = false;

    loop {
        // === Backpressure retry loop ===
        // If we have a pending command, try to send it before awaiting new events.
        if let Some((addr, msgs)) = pending_egress.take() {
            match writer.send_data(addr.clone(), &msgs).await {
                Ok(_) => {}
                Err(TransportError::UnackedBuffer(_)) => {
                    // Buffer full: wait for a slot to free (§13.5.3).
                    session_ctx.outgoing_unacked_buffer().wait_for_free_slot().await;
                    pending_egress = Some((addr, msgs));
                    continue;
                }
                Err(TransportError::Protocol(ProtocolError::UnexpectedFrame(_))) => {
                    // No credits available. Yield to allow reader to process incoming Acks/Grants.
                    // (A dedicated credit Notify can be added later, yield is safe here).
                    yield_now().await;
                    pending_egress = Some((addr, msgs));
                    continue;
                }
                Err(e) => {
                    tracing::error!(session_id, error = %e, "Writer egress fatal error");
                    connection_token.cancel();
                    return Err(e);
                }
            }
        }

        tokio::select! {
            biased;

            _ = connection_token.cancelled() => {
                log_ack_metrics(session_id, &ack_coalescer);
                tracing::info!(session_id, "Writer task cancelled");
                return Ok(());
            }

            cmd = ctrl_rx.recv() => {
                match cmd {
                    Some(command) => {
                        let was_idle = !ack_coalescer.has_pending();
                        let immediate: Option<Frame> = match command {
                            ControlCommand::Ack { sequence } => {
                                match ack_coalescer.record_ack(sequence) {
                                    AckAction::Buffer => {
                                        if was_idle { ack_flush_interval.reset(); }
                                        None
                                    }
                                    AckAction::Flush => {
                                        if !flush_acks(&mut writer, &mut ack_coalescer, &mut ack_batch, &connection_token, session_id).await? {
                                            return Ok(());
                                        }
                                        None
                                    }
                                    AckAction::Republish => Some(create_ack_frame(sequence)),
                                }
                            }
                            ControlCommand::CumulativeAck { cumulative_sequence } => {
                                ack_coalescer.note_cumulative_published(cumulative_sequence);
                                Some(create_cumulative_ack_frame(cumulative_sequence))
                            }
                            ControlCommand::Drop { sequence, reason } => {
                                ack_coalescer.record_drop(sequence);
                                Some(create_drop_frame(sequence, reason))
                            }
                            ControlCommand::Pong(echo) => Some(build_pong_frame(echo)),
                        };

                        if let Some(frame) = immediate {
                            if !send_control_frame(&mut writer, frame, &connection_token, session_id).await? {
                                return Ok(());
                            }
                        }
                    }
                    None => {
                        let _ = flush_acks(&mut writer, &mut ack_coalescer, &mut ack_batch, &connection_token, session_id).await?;
                        log_ack_metrics(session_id, &ack_coalescer);
                        tracing::info!(session_id, "Control channel closed, writer exiting");
                        return Ok(());
                    }
                }
            }

            _ = ack_flush_interval.tick(), if ack_coalescer.has_pending() => {
                if !flush_acks(&mut writer, &mut ack_coalescer, &mut ack_batch, &connection_token, session_id).await? {
                    return Ok(());
                }
            }

            _ = coalescer.notified() => {
                let hot_pending = coalescer.take_pending_hot();
                let cold_pending = coalescer.take_pending_cold();
                let credit_manager = session_ctx.incoming_credit_manager();
                let watermark = session_ctx.l2_state().current_send_sequence();

                if hot_pending {
                    let total = credit_manager.total_returned_hot();
                    if total != last_published_hot {
                        last_published_hot = total;
                        if let Err(e) = writer.send_credit_grant(CreditGrantPayload::CREDIT_TYPE_HOT, total, watermark, Bytes::new()).await {
                            connection_token.cancel();
                            return Err(e);
                        }
                    }
                }

                if cold_pending {
                    let total = credit_manager.total_returned_cold();
                    if total != last_published_cold {
                        last_published_cold = total;
                        if let Err(e) = writer.send_credit_grant(CreditGrantPayload::CREDIT_TYPE_COLD, total, watermark, Bytes::new()).await {
                            connection_token.cancel();
                            return Err(e);
                        }
                    }
                }
            }

            _ = refresh_interval.tick() => {
                let credit_manager = session_ctx.incoming_credit_manager();
                let watermark = session_ctx.l2_state().current_send_sequence();

                let hot_total = credit_manager.total_returned_hot();
                if hot_total != last_published_hot {
                    last_published_hot = hot_total;
                    if let Err(e) = writer.send_credit_grant(CreditGrantPayload::CREDIT_TYPE_HOT, hot_total, watermark, Bytes::new()).await {
                        connection_token.cancel();
                        return Err(e);
                    }
                }

                let cold_total = credit_manager.total_returned_cold();
                if cold_total != last_published_cold {
                    last_published_cold = cold_total;
                    if let Err(e) = writer.send_credit_grant(CreditGrantPayload::CREDIT_TYPE_COLD, cold_total, watermark, Bytes::new()).await {
                        connection_token.cancel();
                        return Err(e);
                    }
                }
            }

            _ = retransmit_interval.tick() => {
                let timed_out = session_ctx.outgoing_unacked_buffer().get_timed_out_frames(ack_timeout);
                for (seq, frame, _address, retransmit_count) in timed_out {
                    if retransmit_count >= max_retransmit_attempts {
                        connection_token.cancel();
                        return Err(TransportError::Session(format!("max retransmit attempts ({}) for seq {}", max_retransmit_attempts, seq)));
                    }
                    if let Err(e) = writer.retransmit_data(frame).await {
                        connection_token.cancel();
                        return Err(e);
                    }
                    session_ctx.outgoing_unacked_buffer().mark_retransmitted(seq);
                }
            }

            frame = raw_frame_rx.recv(), if !raw_closed => {
                match frame {
                    Some(frame) => {
                        if let Err(e) = writer.send_raw_frame(frame).await {
                            connection_token.cancel();
                            return Err(e);
                        }
                    }
                    None => { raw_closed = true; }
                }
            }

            egress_cmd = egress_rx.recv(), if !egress_closed && pending_egress.is_none() => {
                match egress_cmd {
                    Some(EgressCommand::Data { address, messages }) => {
                        pending_egress = Some((address, messages));
                    }
                    None => { egress_closed = true; }
                }
            }
        }
    }
}

/// Drains the coalescer and transmits the produced commands.
///
/// Returns `Ok(false)` when the connection was cancelled mid-flush: the caller
/// exits cleanly. A transport error is returned as-is after latching teardown.
async fn flush_acks<S>(
    writer: &mut IPCEndpointWriter<S>,
    ack_coalescer: &mut AckCoalescer,
    batch: &mut Vec<ControlCommand>,
    connection_token: &CancellationToken,
    session_id: u64,
) -> Result<bool, TransportError>
where
    S: AsyncWrite + Unpin + Send,
{
    batch.clear();
    ack_coalescer.flush_into(batch);

    for command in batch.drain(..) {
        let frame = build_control_frame(command, session_id);
        if !send_control_frame(writer, frame, connection_token, session_id).await? {
            return Ok(false);
        }
    }

    Ok(true)
}

/// Sends one non-sequenced control frame, observing the shutdown signal.
///
/// `FramedWrite::send` is feed + flush; a cancellation mid-flush may leave a
/// partial frame on the wire, which `send_raw_frame` latches as fatal (§13.3).
/// Returns `Ok(false)` if the token fired first.
async fn send_control_frame<S>(
    writer: &mut IPCEndpointWriter<S>,
    frame: Frame,
    connection_token: &CancellationToken,
    session_id: u64,
) -> Result<bool, TransportError>
where
    S: AsyncWrite + Unpin + Send,
{
    let send_fut = writer.send_raw_frame(frame);
    tokio::select! {
        biased;
        _ = connection_token.cancelled() => {
            tracing::info!(
                session_id,
                "Writer task cancelled during flush"
            );
            Ok(false)
        }
        result = send_fut => {
            match result {
                Ok(()) => Ok(true),
                Err(e) => {
                    tracing::error!(
                        session_id,
                        error = %e,
                        "Writer transport error"
                    );
                    connection_token.cancel();
                    Err(e)
                }
            }
        }
    }
}

/// Translates a `ControlCommand` into a wire frame.
///
/// All command types are non-sequenced (L2 §13.1): no `session_sequence` is
/// consumed, no slot in `UnackedBuffer` is reserved.
fn build_control_frame(command: ControlCommand, session_id: u64) -> Frame {
    match command {
        ControlCommand::Ack { sequence } => {
            tracing::debug!(
                session_id,
                sequence,
                "Sending Ack (single)"
            );
            create_ack_frame(sequence)
        }
        ControlCommand::CumulativeAck { cumulative_sequence } => {
            tracing::debug!(
                session_id,
                cumulative_sequence,
                "Sending Ack (cumulative)"
            );
            create_cumulative_ack_frame(cumulative_sequence)
        }
        ControlCommand::Drop { sequence, reason } => {
            tracing::debug!(
                session_id,
                sequence,
                reason,
                "Sending Drop"
            );
            create_drop_frame(sequence, reason)
        }
        ControlCommand::Pong(echo) => {
            tracing::debug!(
                session_id,
                original_ts = echo.original_timestamp,
                response_ts = echo.response_timestamp,
                "Sending Pong"
            );
            build_pong_frame(echo)
        }
	  
									  
    }
}

/// Reports coalescing efficiency at teardown (§15.3, exported in Stage 9).
fn log_ack_metrics(session_id: u64, c: &AckCoalescer) {
    tracing::info!(
        session_id,
        acks_recorded = c.acks_recorded(),
        drops_recorded = c.drops_recorded(),
        republished = c.republished(),
        cumulative_frames = c.cumulative_frames(),
        single_frames = c.single_frames(),
        compression_ratio = c.compression_ratio(),
        "Ack coalescer summary"
    );
}
