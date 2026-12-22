// arcella-broker/src/server/reader.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

//! Reader loop: receives frames from the peer and dispatches them.
//!
//! The reader is the more latency-sensitive side (it drives credit return and
//! Ack timing) so it runs inline on the supervisor's task.

use bytes::Buf;
use std::sync::Arc;
use tokio::io::AsyncRead;
use tokio_util::sync::CancellationToken;

use crate::broker_core::l2::{
    BufferedFrame,
    DropReason,
    FrameOutcome,
    IncomingClassification,
    SessionState,
    SharedOutcomeJournal,
    TryPushError,
    lock_journal,
};
use crate::broker_core::security::{ServerSessionContext, SessionContext};
use crate::broker_core::transport::{
    ControlTx,
    ControlCommand,
    IPCEndpointReader,
    Sender,
    TransportError,
};
use crate::protocol::{
    Frame, FrameType,
    ProtocolError,
    payloads::{
        AcknowledgePayload,
        CreditGrantPayload,
        ParsedDataPayload,
        SubscribePayload,
        UnsubscribePayload,
    },
};

use super::subscription_bridge::SubscriptionBridge;

/// Reader loop: receives frames from the peer and dispatches them.
///
/// # Shutdown signal
///
/// The caller passes the **connection-level** cancellation token. This is
/// the only shutdown observer; it covers:
///
/// * GC-driven shutdown (via `session_ctx.cancellation_token` → child),
/// * fatal error in the writer actor,
/// * explicit cancellation from tests / admin.
///
/// On a local fatal outcome the reader cancels the token itself so the
/// writer wakes up promptly.
///
/// # Termination conditions
///
/// * Peer drops the connection (`recv()` returns `None`).
/// * A `Close` frame is received.
/// * A transport error occurs (CRC mismatch, socket error).
/// * A protocol violation is detected (credit overflow, malformed Ping).
/// * `connection_token` is cancelled externally.
pub async fn reader_loop<S>(
    mut reader: IPCEndpointReader<S>,
    ctrl: ControlTx,
    raw_frame_tx: Sender<Frame>,
    session_ctx: Arc<ServerSessionContext>,
    connection_token: CancellationToken,
    subscription_bridge: &mut SubscriptionBridge,
    outcome_journal: &SharedOutcomeJournal,
) -> Result<(), TransportError>
where
    S: AsyncRead + Unpin + Send + 'static,
{
    loop {
        tokio::select! {
            biased;

            // Shutdown: GC-driven, peer Close, or fatal in writer task.
            _ = connection_token.cancelled() => {
                tracing::info!(
                    session_id = session_ctx.session_id(),
                    "Reader task cancelled"
                );
                return Ok(());
            }

            // Read next frame from peer.
            result = reader.recv() => {
                match result {
                    Ok(Some(frame)) => {
                        session_ctx.touch();

                        // Close (0x07) is a terminal signal: cancel the connection
                        // token and exit. The writer will observe the cancellation
                        // via its biased select and stop. The supervisor joins both
                        // halves and performs cleanup.
                        if frame.frame_type == FrameType::Close as u8 {
                            tracing::info!(
                                session_id = session_ctx.session_id(),
                                "Peer requested graceful close"
                            );
                            connection_token.cancel();
                            return Ok(());
                        }

                        if let Err(e) = dispatch_incoming_frame(
                            &frame,
                            &ctrl,
                            &raw_frame_tx,
                            session_ctx.as_ref(),
                            subscription_bridge,
                            outcome_journal,
                        ).await {
                            tracing::error!(
                                session_id = session_ctx.session_id(),
                                error = %e,
                                "Frame dispatch failed"
                            );
                            // Fatal error: tear down the connection.
                            connection_token.cancel();
                            return Err(e);
                        }
                    }
                    Ok(None) => {
                        // Peer closed the connection gracefully.
                        tracing::info!(
                            session_id = session_ctx.session_id(),
                            "Peer closed connection (EOF)"
                        );
                        connection_token.cancel();
                        return Ok(());
                    }
                    Err(e) => {
                        // Transport error: CRC mismatch, I/O failure, etc.
                        tracing::error!(
                            session_id = session_ctx.session_id(),
                            error = %e,
                            "Reader transport error"
                        );
                        connection_token.cancel();
                        return Err(e);
                    }
                }
            }
        }
    }
}

async fn dispatch_incoming_frame(
    frame: &Frame,
    ctrl: &ControlTx,
    raw_frame_tx: &Sender<Frame>,
    session_ctx: &ServerSessionContext,
    subscription_bridge: &mut SubscriptionBridge,
    outcome_journal: &SharedOutcomeJournal,
) -> Result<(), TransportError> {
    match frame.frame_type {
        t if t == FrameType::Data as u8 => {
            handle_data_frame_reader(frame, ctrl, session_ctx, outcome_journal).await
        }
        t if t == FrameType::Acknowledge as u8 => handle_ack_frame(frame, session_ctx),
        t if t == FrameType::Drop as u8 => handle_drop_frame(frame, session_ctx),
        t if t == FrameType::CreditGrant as u8 => {
            handle_credit_grant_frame(frame, session_ctx)
        }
        t if t == FrameType::Ping as u8 => handle_ping_frame(frame, ctrl),
        t if t == FrameType::Pong as u8 => {
            // Pong is a reply to our Ping; no action needed.
            tracing::debug!(
                session_id = session_ctx.session_id(),
                "Received Pong (liveness confirmed)"
            );
            Ok(())
        }
        t if t == FrameType::Subscribe as u8 => {
            handle_subscribe_frame(frame, raw_frame_tx, subscription_bridge, session_ctx)
        }
        t if t == FrameType::Unsubscribe as u8 => {
            handle_unsubscribe_frame(frame, raw_frame_tx, subscription_bridge, session_ctx)
        }
        _ => {
            if frame.typed_frame_type().is_none() {
                tracing::warn!(
                    session_id = session_ctx.session_id(),
                    frame_type = frame.frame_type,
                    "Ignoring unknown frame type in reader loop"
                );
                return Ok(());
            }

            tracing::warn!(
                session_id = session_ctx.session_id(),
                frame_type = frame.frame_type,
                "Unexpected frame type in reader loop"
            );
            Err(ProtocolError::UnexpectedFrame(format!("0x{:02x}", frame.frame_type)).into())
        }
    }
}

// ============================================================================
// Per-frame handlers
// ============================================================================

/// Handles an incoming `Data` frame in the reader task.
///
/// # Responsibilities (L2 v3)
///
/// The reader does exactly three things:
/// 1. Classifies the sequence number (New/Duplicate/Gap).
/// 2. Consumes a hot credit.
/// 3. Pushes the frame into the Hot Buffer.
///
/// Terminal outcomes (Ack/Drop), bridge invocation, and credit replenishment
/// are the dispatcher's job. This separation prevents double-processing.
///
/// # Errors
///
/// - `Protocol(UnexpectedFrame)`: sequence gap detected (§13.4.3).
/// - `Protocol(UnexpectedFrame)`: hot credit exhausted (peer violated window).
/// - `Protocol(UnexpectedFrame)`: Hot Buffer full (capacity = credit window violated).
async fn handle_data_frame_reader(
    frame: &Frame,
    ctrl: &ControlTx,
    session_ctx: &ServerSessionContext,
    outcome_journal: &SharedOutcomeJournal,
) -> Result<(), TransportError> {
    // 1. Parse the Data payload (zero-copy extraction of address + messages_raw).
    let mut payload_buf = frame.payload.clone();
    let parsed = ParsedDataPayload::decode(&mut payload_buf)
        .map_err(|e| TransportError::Protocol(e.into()))?;

    let session_sequence = parsed.session_sequence;
    let state = session_ctx.l2_state();

    tracing::debug!(
        session_id = session_ctx.session_id(),
        session_sequence,
        address = %String::from_utf8_lossy(&parsed.address),
        messages_raw_len = parsed.messages_raw.len(),
        "Received Data frame"
    );

    // 2. Classify the sequence number (L2 §13.4).
    match state.classify_incoming(session_sequence) {
        IncomingClassification::New => {
            // New frame: stage it into the Hot Buffer.

            // 2a. Consume one hot credit before staging (§8.4.3).
            let credit_manager = session_ctx.incoming_credit_manager();
            if !credit_manager.hot().consume() {
                tracing::warn!(
                    session_id = session_ctx.session_id(),
                    session_sequence,
                    "Client violated credit protocol (no hot credits available)"
                );
                // Send Drop with reason = buffer_overflow (1).
                ctrl.try_send(ControlCommand::Drop {
                    sequence: session_sequence,
                    reason: 1,
                })
                .map_err(|e| {
                    TransportError::Session(format!(
                        "Control queue error on Drop (fatal until §13.6): {:?}",
                        e
                    ))
                })?;
                return Err(ProtocolError::UnexpectedFrame(
                    "Client exceeded hot credit limit".into(),
                )
                .into());
            }

            // 2b. Push into Hot Buffer (§8.6).
            let buffered = BufferedFrame {
                session_sequence,
                address: parsed.address.clone(),
                messages_raw: parsed.messages_raw.clone(),
            };

            match session_ctx.incoming_hot_buffer_sender().try_push(buffered) {
                Ok(()) => {
                    // Watermark advances ONLY after successful staging (§13.4.7).
                    state.advance_last_received(session_sequence);
                    Ok(())
                }
                Err(TryPushError::Full) => {
                    tracing::error!(
                        session_id = session_ctx.session_id(),
                        session_sequence,
                        "Hot buffer overflow: peer exceeded the credit window (§8.6.1)"
                    );
                    // Replenish the credit we just consumed.
                    credit_manager.hot().replenish();
                    Err(ProtocolError::UnexpectedFrame(
                        "hot buffer overflow: credit window violated".into(),
                    )
                    .into())
                }
                Err(TryPushError::Closed) => {
                    tracing::info!(
                        session_id = session_ctx.session_id(),
                        session_sequence,
                        "Hot buffer consumer closed; tearing down"
                    );
                    // Replenish the credit we just consumed.
                    credit_manager.hot().replenish();
                    Err(TransportError::Session(
                        "ingress dispatcher terminated".to_string(),
                    ))
                }
            }
        }

        IncomingClassification::Duplicate => {
            // Duplicate: classify via outcome journal (§13.4.4).
            handle_duplicate_data(
                session_sequence,
                ctrl,
                state,
                outcome_journal,
                session_ctx,
            )
        }

        IncomingClassification::Gap => {
            // Sequence gap: fatal protocol violation (§13.4.3).
            tracing::error!(
                session_id = session_ctx.session_id(),
                session_sequence,
                expected = state.last_received_sequence() + 1,
                "Sequence hole on an ordered stream (§13.4.3)"
            );
            Err(ProtocolError::UnexpectedFrame(format!(
                "sequence hole: got {}, expected {}",
                session_sequence,
                state.last_received_sequence() + 1
            ))
            .into())
        }
    }
}

/// Handles a duplicate Data frame per the §13.4.4 classification table.
///
/// # Classification Order (first match wins)
///
/// 1. **Staging**: `last_resolved < seq <= last_received` — frame is in the
///    Hot Buffer or being processed by the dispatcher. Ignore (no Ack yet).
///
/// 2. **Cold custody** (Stage 10, not implemented yet): frame is in a cold
///    cell. Ignore.
///
/// 3. **Journal evidence**: look up the outcome in the journal.
///    - `Delivered` → re-send `Ack` (idempotent).
///    - `Dropped { reason }` → re-send `Drop` with original reason (idempotent).
///    - `None` → ignore (no evidence of prior processing).
///
/// # Important
///
/// Ack without proof of delivery is **forbidden** (§13.4.5). A duplicate
/// must never be acknowledged speculatively.
fn handle_duplicate_data(
    session_sequence: u64,
    ctrl: &ControlTx,
    state: &SessionState,
    outcome_journal: &SharedOutcomeJournal,
    session_ctx: &ServerSessionContext,
) -> Result<(), TransportError> {
    // 1. Staging: last_resolved < seq <= last_received.
    if session_sequence > state.last_resolved_sequence() {
        tracing::debug!(
            session_id = session_ctx.session_id(),
            session_sequence,
            "Duplicate still staged; ignored (§13.4.4)"
        );
        return Ok(());
    }

    // 2. Cold custody — Stage 10. Not implemented yet.

    // 3. Journal evidence.
    let evidence = lock_journal(outcome_journal).lookup(session_sequence);

    match evidence {
        Some(FrameOutcome::Delivered) => {
            // Re-send Ack (idempotent, no credit consumed).
            ctrl.try_send(ControlCommand::Ack {
                sequence: session_sequence,
            })
            .map_err(|e| {
                TransportError::Session(format!(
                    "Control queue error on duplicate Ack: {:?}",
                    e
                ))
            })?;
        }
        Some(FrameOutcome::Dropped { reason }) => {
            // Re-send Drop with original reason (idempotent, no credit consumed).
            ctrl.try_send(ControlCommand::Drop {
                sequence: session_sequence,
                reason,
            })
            .map_err(|e| {
                TransportError::Session(format!(
                    "Control queue error on duplicate Drop: {:?}",
                    e
                ))
            })?;
        }
        None => {
            // No evidence → ignore. Ack without proof is forbidden (§13.4.5).
            tracing::warn!(
                session_id = session_ctx.session_id(),
                session_sequence,
                "Duplicate with no journal evidence; ignored (§13.4.4)"
            );
        }
    }

    Ok(())
}

/// Handles an incoming `Acknowledge` frame (0x03).
///
/// Dispatches by mode (§7.4.1):
/// - **Single** (mode 0x0) — removes one slot from `UnackedBuffer`, replenishes one credit.
/// - **Cumulative** (mode 0x1) — removes all slots ≤ `cumulative_sequence`,
///   replenishes that many credits atomically.
/// - **Block** (mode 0x2) — TODO: Stage 10, ignored with warning.
/// - **CumulativeAndBlock** (mode 0x3) — TODO: Stage 10, ignored with warning.
///
/// Idempotent: duplicate Acks for already-acknowledged sequences are silently ignored.
fn handle_ack_frame(
    frame: &Frame,
    session_ctx: &ServerSessionContext,
) -> Result<(), TransportError> {
    let mut payload = frame.payload.clone();
    let ack = AcknowledgePayload::decode(&mut payload)
        .map_err(|e| TransportError::Protocol(e.into()))?;

    let unacked = session_ctx.outgoing_unacked_buffer();
    let credits = session_ctx.outgoing_credit_pool();
    let session_id = session_ctx.session_id();

    match ack {
        AcknowledgePayload::Single { sequence } => {
            if unacked.acknowledge(sequence) {
                credits.replenish();
                tracing::debug!(
                    session_id,
                    sequence,
                    "Acknowledged outgoing frame (single)"
                );
            } else {
                tracing::warn!(
                    session_id,
                    sequence,
                    "Received Single Ack for unknown or already acknowledged sequence"
                );
            }
        }

        AcknowledgePayload::Cumulative {
            cumulative_sequence,
        } => {
            let removed = unacked.acknowledge_cumulative(cumulative_sequence);
            if removed > 0 {
                credits.replenish_multiple(removed as u32);
                tracing::debug!(
                    session_id,
                    cumulative_sequence,
                    removed,
                    "Acknowledged outgoing frames (cumulative)"
                );
            } else {
                tracing::warn!(
                    session_id,
                    cumulative_sequence,
                    "Cumulative Ack removed no slots (stale or duplicate)"
                );
            }
        }

        AcknowledgePayload::Block { .. } => {
            // TODO: Stage 10 — implement block-based acknowledgment.
            // Per §7.4.4.9: reserved/unknown modes are ignored with a warning.
            tracing::warn!(
                session_id,
                "Received Block Ack mode (0x2) — not yet implemented, ignored (§7.4.4.9)"
            );
        }

        AcknowledgePayload::CumulativeAndBlock { .. } => {
            // TODO: Stage 10 — implement cumulative + block acknowledgment.
            // Per §7.4.4.9: reserved/unknown modes are ignored with a warning.
            tracing::warn!(
                session_id,
                "Received CumulativeAndBlock Ack mode (0x3) — not yet implemented, ignored (§7.4.4.9)"
            );
        }
    }

    Ok(())
}

/// Handles an incoming `Drop` frame (0x04).
///
/// Removes the matching frame from our `UnackedBuffer` and replenishes one
/// outgoing credit. TODO (Stage 10): start `drop_cooldown_ms` for the
/// affected address.
fn handle_drop_frame(
    frame: &Frame,
    session_ctx: &ServerSessionContext,
) -> Result<(), TransportError> {
    if frame.payload.len() < 9 {
        return Err(TransportError::Session(
            "Malformed Drop frame (too short)".to_string(),
        ));
    }

    let mut payload = frame.payload.clone();
    let drop_seq = payload.get_u64_le();
    let reason_code = payload.get_u8();

    // Map wire code to DropReason (per §7.5). Unknown codes are a protocol violation.
    let reason = match DropReason::from_u8(reason_code) {
        Some(r) => r,
        None => {
            tracing::error!(
                session_id = session_ctx.session_id(),
                drop_seq,
                reason_code,
                "Received Drop with unknown reason code (§7.5)"
            );
            return Err(TransportError::Protocol(
                ProtocolError::UnexpectedFrame(format!("unknown Drop reason: {}", reason_code)),
            ));
        }
    };

    let sink = session_ctx.outgoing_delivery_failure_sink();
    let unacked = session_ctx.outgoing_unacked_buffer();
    let credits = session_ctx.outgoing_credit_pool();
    let cooldown = session_ctx.outgoing_drop_cooldown();

    // resolve_drop performs the strict §9.6.2 sequence atomically from the
    // perspective of the reader task.
    let was_primary = sink.resolve_drop(drop_seq, reason, unacked, credits, cooldown);

    if was_primary {
        tracing::debug!(
            session_id = session_ctx.session_id(),
            drop_seq,
            ?reason,
            "Peer dropped our frame; L3 notified and cooldown started"
        );
    } else {
        tracing::warn!(
            session_id = session_ctx.session_id(),
            drop_seq,
            "Received Drop for unknown or already removed sequence (idempotent no-op)"
        );
    }

    Ok(())
}

/// Handles an incoming `CreditGrant` frame (0x02).
///
/// Per L2 §7.3 and §13.1, CreditGrant is an **idempotent cumulative snapshot**
/// that does NOT consume `session_sequence` and does NOT affect the sender's
/// outgoing window. The sender's window is determined by
/// `hot_credit − UnackedBuffer.len()` (L2 §8.1.1, §8.4.3).
///
/// This handler enforces the §7.3 conservativeness bounds:
/// * `total_returned <= last_sent_sequence` — violation is fatal.
/// * `total_returned < applied_returned` — stale snapshot, ignored.
///
/// The `applied_returned` watermark is advanced via `fetch_max`, making
/// reorder and duplicate reception idempotent.
fn handle_credit_grant_frame(
    frame: &Frame,
    session_ctx: &ServerSessionContext,
) -> Result<(), TransportError> {
    let mut payload_buf = frame.payload.clone();
    let cg = CreditGrantPayload::decode(&mut payload_buf)
        .map_err(|e| TransportError::Protocol(e.into()))?;

    // last_sent_sequence = the highest sequence we have assigned so far.
    // current_send_sequence is the NEXT value to be assigned, so the last
    // actually-assigned value is current − 1 (saturating for the pre-send state).
    let last_sent = session_ctx
        .l2_state()
        .current_send_sequence()
        .saturating_sub(1);

    let credit_manager = session_ctx.incoming_credit_manager();

    match credit_manager.apply_credit_grant(cg.credit_type, cg.total_returned, last_sent) {
        Ok(()) => {
            tracing::debug!(
                session_id = session_ctx.session_id(),
                credit_type = cg.credit_type,
                total_returned = cg.total_returned,
                reference_sequence = cg.reference_sequence,
                address = %String::from_utf8_lossy(&cg.address),
                "Applied CreditGrant snapshot"
            );
            Ok(())
        }
        Err(reason) => {
            // Conservativeness violation: the peer is out of spec. Tear the
            // connection down deterministically — §15.3 expects
            // `credit_conservativeness_violations` metric, emitted here as a
            // tracing::error until Stage 9 wires up the metrics exporter.
            tracing::error!(
                session_id = session_ctx.session_id(),
                credit_type = cg.credit_type,
                total_returned = cg.total_returned,
                last_sent_sequence = last_sent,
                reason,
                "CreditGrant conservativeness violation (§7.3)"
            );
            Err(TransportError::Protocol(
                ProtocolError::UnexpectedFrame(format!(
                    "credit grant conservativeness: {}",
                    reason
                )),
            ))
        }
    }
}

/// Handles an incoming `Ping` frame (0x10) by enqueuing a `Pong` reply.
///
/// The reply is dispatched via `ControlTx::try_pong`, which is
/// non-blocking and silently drops the reply if the pong lane is full
/// (the prober will re-ping on its own schedule).
///
/// A malformed Ping (payload size != 16) is reported as a session error
/// and tears the connection down.
fn handle_ping_frame(frame: &Frame, ctrl: &ControlTx) -> Result<(), TransportError> {
    let response_timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    match crate::broker_core::transport::PongEcho::from_ping_payload(
        &frame.payload,
        response_timestamp,
    ) {
        Some(echo) => {
            ctrl.try_pong(echo);
            tracing::debug!("Enqueued Pong reply");
            Ok(())
        }
        None => {
            tracing::warn!("Malformed Ping frame (payload size != 16)");
            Err(TransportError::Session(
                "Malformed Ping frame".to_string(),
            ))
        }
    }
}

/// Handles an incoming `Subscribe` frame (0x20).
///
/// # Protocol flow (§17.2, §17.7)
///
/// 1. Decode `SubscribePayload` — malformed payload is a **fatal** protocol
///    violation (`TransportError::Protocol`) that tears the connection down.
/// 2. Delegate to `SubscriptionBridge::subscribe` which performs the full
///    §17.2 validation sequence and returns a `SubscribeAck` frame. All
///    semantic refusals (NotFound, Occupied, PermissionDenied, QuotaExceeded)
///    are encoded inside the returned frame and are **non-fatal**.
/// 3. Enqueue the ack frame through the raw frame channel for the writer
///    actor to transmit. Overflow is non-fatal: the client will timeout on
///    `subscribe_request_timeout_ms` and retry (§17.4).
fn handle_subscribe_frame(
    frame: &Frame,
    raw_frame_tx: &Sender<Frame>,
    subscription_bridge: &mut SubscriptionBridge,
    session_ctx: &ServerSessionContext,
) -> Result<(), TransportError> {
    let mut payload_buf = frame.payload.clone();
    let subscribe_payload = SubscribePayload::decode(&mut payload_buf)
        .map_err(|e| TransportError::Protocol(e.into()))?;

    tracing::debug!(
        session_id = session_ctx.session_id(),
        request_id = subscribe_payload.request_id,
        "Processing Subscribe"
    );

    let ack_frame = subscription_bridge.subscribe(subscribe_payload);

    // SubscribeAck через raw frame channel. Overflow is non-fatal:
    // the client will timeout and retry (§17.4).
    if let Err(e) = raw_frame_tx.try_send(ack_frame) {
        tracing::warn!(
            session_id = session_ctx.session_id(),
            error = %e,
            "Failed to enqueue SubscribeAck (raw frame channel full or closed)"
        );
    }

    Ok(())
}

/// Handles an incoming `Unsubscribe` frame (0x21).
///
/// Same error model as Subscribe: decode failure is fatal, semantic
/// refusals (NotSubscribed, InvalidAddress) are non-fatal and encoded
/// in the returned SubscribeAck.
fn handle_unsubscribe_frame(
    frame: &Frame,
    raw_frame_tx: &Sender<Frame>,
    subscription_bridge: &mut SubscriptionBridge,
    session_ctx: &ServerSessionContext,
) -> Result<(), TransportError> {
    let mut payload_buf = frame.payload.clone();
    let unsubscribe_payload = UnsubscribePayload::decode(&mut payload_buf)
        .map_err(|e| TransportError::Protocol(e.into()))?;

    tracing::debug!(
        session_id = session_ctx.session_id(),
        request_id = unsubscribe_payload.request_id,
        "Processing Unsubscribe"
    );

    let ack_frame = subscription_bridge.unsubscribe(unsubscribe_payload);

    if let Err(e) = raw_frame_tx.try_send(ack_frame) {
        tracing::warn!(
            session_id = session_ctx.session_id(),
            error = %e,
            "Failed to enqueue SubscribeAck for Unsubscribe (raw frame channel full or closed)"
        );
    }

    Ok(())
}
