// arcella-broker/src/server/writer.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

//! Writer actor: the single serialization point of the outgoing direction (L2 §13.2).
//!
//! Handles control commands (Ack/Drop/Pong), CreditGrant refresh, retransmission
//! timers, raw frames (SubscribeAck), and egress Data from subscription pumps.

use bytes::Bytes;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWrite;
use tokio::time::{
    MissedTickBehavior,
    interval,
};
use tokio_util::sync::CancellationToken;

use crate::broker_core::l2::{AckAction, AckCoalescer};
use crate::broker_core::security::{ServerSessionContext, SessionContext};
use crate::broker_core::transport::{
    ControlRx,
    ControlCommand,
    CreditCoalescer,
    EgressRx,
    EgressCommand,
    EndpointWriterExt,
    IPCEndpointWriter,
    Receiver,
    TransportError,
    build_pong_frame,
};
use crate::protocol::{
    payloads::CreditGrantPayload,
    Frame,
    create_ack_frame,
    create_cumulative_ack_frame,
    create_drop_frame,
};

/// The single writer task for the outgoing direction (L2 §13.2).
///
/// # Inputs
///
/// * `writer` — write-half of the split endpoint. Only this task ever touches
///   it, so `session_sequence` assignment order matches write order by
///   construction.
/// * `ctrl_rx` — non-blocking queue of control commands from the reader
///   (Ack, Drop, Pong). See `ipc::control` for capacity and overflow rules.
/// * `session_ctx` — for logging and, later, for egress Data dispatch.
/// * `connection_token` — shared shutdown signal.
/// * `coalescer` — accumulates deferred credit returns from the reader.
///
/// # Loop
///
/// Awaits `ctrl_rx.recv()` with a biased select against the cancellation
/// token. On each command it builds the matching frame and transmits it via
/// `EndpointWriterExt::send_raw_frame`, which enforces the negotiated size
/// ceiling and the fatal-latch check.
///
/// # CreditGrant Snapshots (L2 §7.3, §8.5)
///
/// The writer reads the authoritative total_returned counters from
/// CreditManager when the coalescer wakes it; the coalescer itself carries
/// no amounts (§8.4.6).
///
/// # Fatal outcomes
///
/// Any transport error (I/O, codec, post-latch broken session) cancels the
/// connection token and returns the error to the supervisor. No retry —
/// §13.3 mandates teardown + Resume for post-assignment failures.
pub async fn writer_actor<S>(
    mut writer: IPCEndpointWriter<S>,
    mut ctrl_rx: ControlRx,
    mut raw_frame_rx: Receiver<Frame>,
    mut egress_rx: EgressRx,
    session_ctx: Arc<ServerSessionContext>,
    connection_token: CancellationToken,
    coalescer: Arc<CreditCoalescer>,
    max_retransmit_attempts: u32,
) -> Result<(), TransportError>
where
    S: AsyncWrite + Unpin + Send + 'static,
{
    let session_id = session_ctx.session_id();

    // === Periodic timers (§8.5 refresh, §13.6 retransmission) ===
    let ack_timeout = Duration::from_millis(
        session_ctx.limits().ack_timeout_ms as u64,
    );
    let refresh_period = Duration::from_millis(
        session_ctx.limits().credit_refresh_interval_ms as u64,
    );
    // Check retransmissions 4 times per timeout window for responsiveness.
    let retransmit_check_period = ack_timeout / 4;

    let mut refresh_interval = interval(refresh_period);
    refresh_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

    let mut retransmit_interval = interval(retransmit_check_period);
    retransmit_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

    // Ack coalescing is sized from the incoming window: the threshold must stay
    // below hot_credit so the peer never stalls waiting for a flush.
    let mut ack_coalescer = AckCoalescer::with_window(session_ctx.limits().hot_credit);
    let mut ack_flush_interval = interval(ack_coalescer.flush_interval());
    ack_flush_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

    // Reused across flushes: the steady state performs no allocation.
    let mut ack_batch: Vec<ControlCommand> = Vec::with_capacity(8);

    // Consume the first immediate tick from all intervals.
    refresh_interval.tick().await;
    retransmit_interval.tick().await;
    ack_flush_interval.tick().await;

    // Last published CreditGrant totals. Snapshots are idempotent (§7.3), so
    // re-publishing an unchanged value is legal — we only avoid pure noise.
    let mut last_published_hot: u64 = 0;
    let mut last_published_cold: u64 = 0;

    loop {
        tokio::select! {
            biased;

            // Shutdown: GC-driven, reader fatal, or explicit cancel.
            _ = connection_token.cancelled() => {
                log_ack_metrics(session_id, &ack_coalescer);
                tracing::info!(
                    session_id = session_ctx.session_id(),
                    "Writer task cancelled"
                );
                return Ok(());
            }

            // Dispatch next control command from the reader.
            cmd = ctrl_rx.recv() => {
                match cmd {
                    Some(command) => {
                        let was_idle = !ack_coalescer.has_pending();

                        // Acks are buffered; everything else goes out at once.
                        let immediate: Option<Frame> = match command {
                            ControlCommand::Ack { sequence } => {
                                match ack_coalescer.record_ack(sequence) {
                                    AckAction::Buffer => {
                                        if was_idle {
                                            // Start a fresh batching window.
                                            ack_flush_interval.reset();
                                        }
                                        None
                                    }
                                    AckAction::Flush => {
                                        if !flush_acks(
                                            &mut writer,
                                            &mut ack_coalescer,
                                            &mut ack_batch,
                                            &connection_token,
                                            session_id,
                                        ).await? {
                                            return Ok(());
                                        }
                                        None
                                    }
                                    AckAction::Republish => {
                                        // Peer retransmitted a sequence we already
                                        // resolved (§13.4.4): answer immediately.
                                        Some(create_ack_frame(sequence))
                                    }
                                }
                            }
                            ControlCommand::CumulativeAck { cumulative_sequence } => {
                                ack_coalescer.note_cumulative_published(cumulative_sequence);
                                Some(create_cumulative_ack_frame(cumulative_sequence))
                            }
                            ControlCommand::Drop { sequence, reason } => {
                                // Record before sending: the watermark may only
                                // pass a Drop that is already on the wire.
                                ack_coalescer.record_drop(sequence);
                                Some(create_drop_frame(sequence, reason))
                            }
                            ControlCommand::Pong(echo) => Some(build_pong_frame(echo)),
                        };

                        if let Some(frame) = immediate {
                            if !send_control_frame(
                                &mut writer,
                                frame,
                                &connection_token,
                                session_id,
                            ).await? {
                                return Ok(());
                            }
                        }
                    }
                    None => {
                        // Control channel closed: the reader is exiting. Publish
                        // whatever is still buffered, then stop.
                        let _ = flush_acks(
                            &mut writer,
                            &mut ack_coalescer,
                            &mut ack_batch,
                            &connection_token,
                            session_id,
                        ).await?;
                        log_ack_metrics(session_id, &ack_coalescer);
                        tracing::info!(
                            session_id = session_ctx.session_id(),
                            "Control channel closed, writer exiting"
                        );
                        return Ok(());
                    }
                }
            }

            // === §7.4: Periodic flush of coalesced Acks ===
            _ = ack_flush_interval.tick(), if ack_coalescer.has_pending() => {
                if !flush_acks(
                    &mut writer,
                    &mut ack_coalescer,
                    &mut ack_batch,
                    &connection_token,
                    session_id,
                ).await? {
                    return Ok(());
                }
            }

            _ = coalescer.notified() => {
                // The coalescer carries no amounts (§8.4.6): drain the
                // pending flags, then load the authoritative totals from
                // the CreditManager. Increments happened at the primary
                // outcome moments, so the snapshot can never lag behind.
                let hot_pending = coalescer.take_pending_hot();
                let cold_pending = coalescer.take_pending_cold();
                let credit_manager = session_ctx.incoming_credit_manager();

                if hot_pending {
                    let total = credit_manager.total_returned_hot();
                    if total != last_published_hot {
                        last_published_hot = total;
                        let watermark = session_ctx.l2_state().current_send_sequence();
                        tracing::debug!(
                            session_id,
                            total_returned = total,
                            "Sending hot CreditGrant snapshot"
                        );
                        if let Err(e) = writer.send_credit_grant(
                            CreditGrantPayload::CREDIT_TYPE_HOT,
                            total,
                            watermark,
                            Bytes::new(),
                        ).await {
                            tracing::error!(
                                session_id,
                                error = %e,
                                "Writer failed to send CreditGrant"
                            );
                            connection_token.cancel();
                            return Err(e);
                        }
                    }
                }

                if cold_pending {
                    let total = credit_manager.total_returned_cold();
                    if total != last_published_cold {
                        last_published_cold = total;
                        let watermark = session_ctx.l2_state().current_send_sequence();
                        tracing::debug!(
                            session_id,
                            total_returned = total,
                            "Sending cold CreditGrant snapshot"
                        );
                        if let Err(e) = writer.send_credit_grant(
                            CreditGrantPayload::CREDIT_TYPE_COLD,
                            total,
                            watermark,
                            Bytes::new(),
                        ).await {
                            tracing::error!(
                                session_id,
                                error = %e,
                                "Writer failed to send cold CreditGrant"
                            );
                            connection_token.cancel();
                            return Err(e);
                        }
                    }
                }
            }

            // === §8.5: Periodic CreditGrant refresh ===
            _ = refresh_interval.tick() => {
                let credit_manager = session_ctx.incoming_credit_manager();
                let watermark = session_ctx.l2_state().current_send_sequence();

                let hot_total = credit_manager.total_returned_hot();
                if hot_total != last_published_hot {
                    last_published_hot = hot_total;
                    tracing::debug!(
                        session_id, total_returned = hot_total,
                        "Periodic hot CreditGrant refresh"
                    );
                    if let Err(e) = writer.send_credit_grant(
                        CreditGrantPayload::CREDIT_TYPE_HOT,
                        hot_total, watermark, Bytes::new(),
                    ).await {
                        connection_token.cancel();
                        return Err(e);
                    }
                }

                let cold_total = credit_manager.total_returned_cold();
                if cold_total != last_published_cold {
                    last_published_cold = cold_total;
                    tracing::debug!(
                        session_id, total_returned = cold_total,
                        "Periodic cold CreditGrant refresh"
                    );
                    if let Err(e) = writer.send_credit_grant(
                        CreditGrantPayload::CREDIT_TYPE_COLD,
                        cold_total, watermark, Bytes::new(),
                    ).await {
                        connection_token.cancel();
                        return Err(e);
                    }
                }
            }

            // === §13.6: Retransmission of timed-out frames ===
            _ = retransmit_interval.tick() => {
                let timed_out = session_ctx
                    .outgoing_unacked_buffer()
                    .get_timed_out_frames(ack_timeout);

                for (seq, frame, _address, retransmit_count) in timed_out {
                    if retransmit_count >= max_retransmit_attempts {
                        tracing::error!(
                            session_id = session_ctx.session_id(),
                            seq, retransmit_count,
                            "Max retransmit attempts exhausted — tearing down"
                        );
                        connection_token.cancel();
                        return Err(TransportError::Session(
                            format!("max retransmit attempts ({}) for seq {}",
                                max_retransmit_attempts, seq),
                        ));
                    }

                    tracing::warn!(
                        session_id = session_ctx.session_id(),
                        seq, retransmit_count,
                        next_attempt = retransmit_count + 1,
                        "Retransmitting timed-out Data frame"
                    );

                    // Retransmit with original seq — no new sequence, no new credit.
                    if let Err(e) = writer.retransmit_data(frame).await {
                        connection_token.cancel();
                        return Err(e);
                    }
                    session_ctx.outgoing_unacked_buffer().mark_retransmitted(seq);
                }
            }

            // Raw frames (SubscribeAck, etc.) — pre-encoded, non-sequenced.
            // Goes through send_raw_frame: no session_sequence consumed, no
            // UnackedBuffer slot reserved.
            frame = raw_frame_rx.recv() => {
                match frame {
                    Some(frame) => {
                        tracing::debug!(
                            session_id = session_ctx.session_id(),
                            frame_type = frame.frame_type,
                            "Sending raw frame from reader"
                        );
                        if let Err(e) = writer.send_raw_frame(frame).await {
                            tracing::error!(
                                session_id = session_ctx.session_id(),
                                error = %e,
                                "Writer transport error on raw frame"
                            );
                            connection_token.cancel();
                            return Err(e);
                        }
                    }
                    None => {
                        tracing::debug!(
                            session_id = session_ctx.session_id(),
                            "Raw frame channel closed"
                        );
                    }
                }
            }

            // Egress Data from subscription pumps — consumes session_sequence,
            // occupies UnackedBuffer slot.
            egress_cmd = egress_rx.recv() => {
                match egress_cmd {
                    Some(EgressCommand::Data { address, messages }) => {
                        tracing::debug!(
                            session_id = session_ctx.session_id(),
                            address = %String::from_utf8_lossy(&address),
                            message_count = messages.len(),
                            "Sending egress Data from subscription pump"
                        );
                        if let Err(e) = writer.send_data(address, &messages).await {
                            tracing::error!(
                                session_id = session_ctx.session_id(),
                                error = %e,
                                "Writer egress error"
                            );
                            connection_token.cancel();
                            return Err(e);
                        }
                    }
                    None => {
                        tracing::debug!(
                            session_id = session_ctx.session_id(),
                            "Egress channel closed"
                        );
                    }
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
