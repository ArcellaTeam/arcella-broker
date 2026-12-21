// arcella-broker/src/server/connection_handler.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

use bytes::{Bytes, Buf};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

use crate::broker_core::{IngressBridge, IngressResult};
use crate::broker_core::l2::{
    BufferedFrame,
    DropReason,
    FrameOutcome,
    HotBuffer,
    HotBufferReceiver,
    IncomingClassification,
    IngressDispatcher, 
    SessionState,
    SharedOutcomeJournal,
    TryPushError,
    lock_journal,
    shared_outcome_journal,
};
use crate::broker_core::registry::LocalRegistry;
use crate::broker_core::security::{
    HandshakeError, 
    HandshakeHandler, 
    SessionContext, 
    ServerSessionContext, 
    SessionManager,
};
use crate::broker_core::transport::{
    build_pong_frame,
    create_control_channel, 
    create_egress_channel,
    create_generic_channel,
    ControlRx,
    ControlTx,
    ControlCommand,
    CreditCoalescer,
    EgressCommand,
    EgressRx,
    EndpointWriterExt,
    IPCEndpoint, 
    IPCEndpointReader,
    IPCEndpointWriter,
    IPCFramedStream, 
    PongEcho,
    Receiver,
    Sender,
    TransportError,
};
use crate::protocol::{
    Frame, FrameType,
    ProtocolError,
    payloads::{
        HelloPayload,
        AuthResponsePayload,
        CreditGrantPayload,
        ParsedDataPayload,
        SubscribePayload,
        UnsubscribePayload,
    },
    create_ack_frame,
    create_drop_frame,
    create_error_frame,
    utils::validate_address,
};

use super::SubscriptionBridge;

struct ConnectionCleanup {
    connection_token: CancellationToken,
    session_manager: Arc<SessionManager>,
    session_id: u64,
    peer_addr: String,
}

impl Drop for ConnectionCleanup {
    fn drop(&mut self) {
        self.connection_token.cancel();
        self.session_manager.remove_session(self.session_id);
        tracing::info!(
            session_id = self.session_id,
            peer = %self.peer_addr,
            "Connection closed, session removed"
        );
    }
}

/// Handles a single IPC connection from accept to disconnect.
///
/// # Phases
///
/// 1. **Handshake** — synchronous exchange of Hello/Welcome/AuthResponse/AuthResult.
///    On any error the function returns immediately and the caller drops the socket.
/// 2. **Registration** — the session is stored in `SessionManager` and a routing
///    binding is created in `LocalRegistry`.
/// 3. **Supervisor** — spawns the writer actor as a dedicated task and runs the
///    reader loop inline. On any fatal error or graceful Close, the connection
///    token is cancelled, both halves are joined, and cleanup runs.
/// 4. **Cleanup** — `SessionManager::remove_session` runs exactly once, on any
///    exit path (graceful close, transport error, timeout).
pub async fn handle_connection<S, B>(
    stream: S,
    peer_addr: String,
    session_manager: Arc<SessionManager>,
    handshake_handler: Arc<HandshakeHandler>,
    local_registry: Arc<LocalRegistry>,
    ingress_bridge: Arc<B>,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: IngressBridge + 'static,
{
    // === Phase 1: Handshake ===
    let (endpoint, session_ctx, hot_buffer_rx) = match perform_handshake(
        stream, 
        &handshake_handler, 
        &session_manager
    ).await {
        Ok(ctx) => ctx,
        Err(e) => {
            tracing::warn!(peer = %peer_addr, error = %e, "Handshake failed, closing connection");
            return Err(e);
        }
    }; 

    tracing::info!(
        session_id = session_ctx.session_id(),
        peer = %peer_addr,
        "Handshake completed, session registered"
    );

    // === Phase 1.5: Connection-level cancellation signal ===
    //
    // Hierarchy:
    //   SessionManager's GC
    //      │  (calls session_ctx.force_close())
    //      ▼
    //   session_ctx.cancellation_token        <- external trigger
    //      │  (child)
    //      ▼
    //   connection_token                      <- observed by reader + writer
    //      │  (child)
    //      ▼
    //   binding tokens                        <- subscription lifetime (17.5)
    let connection_token = session_ctx.cancellation_token.child_token();

        // Arm cleanup BEFORE the supervisor so any exit path removes the session.
    let _cleanup = ConnectionCleanup {
        connection_token: connection_token.clone(),
        session_manager: session_manager.clone(),
        session_id: session_ctx.session_id(),
        peer_addr: peer_addr.clone(),
    };

    // === Phase 2: Supervisor ===
    let result = run_connection_supervisor(
        endpoint,
        session_ctx.clone(),
        ingress_bridge,
        local_registry,
        connection_token,
        hot_buffer_rx,
    )
    .await;

    result
}

/// Performs the handshake protocol: Hello → Welcome → AuthResponse → AuthResult.
///
/// Returns `Arc<SessionContext>` on successful authentication.
/// On any error, the connection must be closed by the caller.
async fn perform_handshake<S>(
    stream: S,
    handshake_handler: &HandshakeHandler,
    session_manager: &SessionManager,
) -> Result<(IPCEndpoint<S>, Arc<ServerSessionContext>, HotBufferReceiver), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    // 1. Create the transport for exchanging control frames.
    let mut transport = IPCFramedStream::new(stream);

    // 2. Receive Hello from the client (with Ping support for keep-alive)
    let hello_frame = recv_handshake_frame(&mut transport).await?;

    if hello_frame.frame_type != FrameType::Hello as u8 {
        tracing::warn!(
            frame_type = hello_frame.frame_type,
            "Unexpected frame during handshake (expected Hello)"
        );

        let err_msg = format!("Expected Hello, got frame type 0x{:02x}", hello_frame.frame_type);
        let err_frame = create_error_frame(400u16, &err_msg);
        let _ = transport.send(err_frame).await;
    
        return Err(HandshakeError::UnexpectedFrame(err_msg).into());
    }
    let mut payload = hello_frame.payload.clone();
    let hello =  HelloPayload::decode(&mut payload)?;    
    tracing::debug!("Received Hello from client");

    // 3. Process Hello → Welcome
    let welcome = handshake_handler.process_hello(&hello)?;

    let welcome_frame = Frame::new(FrameType::Welcome as u8, welcome.encode());
    transport.send(welcome_frame).await?;
    tracing::debug!(
        session_id = welcome.session_id,
        "Sent Welcome"
    );

    let limits = welcome.limits.clone();

    // 4. Receive AuthResponse from the client
    let auth_response_frame = recv_handshake_frame(&mut transport).await?;
    if auth_response_frame.frame_type != FrameType::AuthResponse as u8 {
        let err_msg = format!("Expected AuthResponse (0x05), got frame type 0x{:02x}", auth_response_frame.frame_type);
        
        tracing::warn!(
            frame_type = auth_response_frame.frame_type,
            "Unexpected frame during handshake (expected AuthResponse)"
        );

        let err_frame = create_error_frame(400u16, &err_msg);
        let _ = transport.send(err_frame).await;

        return Err(HandshakeError::UnexpectedFrame(err_msg).into());
    }
    let mut auth_response_bytes = auth_response_frame.payload.clone();
    let auth_response = AuthResponsePayload::decode(&mut auth_response_bytes)
        .map_err(|e| TransportError::Protocol(e.into()))?; 
    tracing::debug!(
        session_id = welcome.session_id,
        "Received AuthResponse from client"
    );

    // 5. Process AuthResponse → AuthResult
    let auth_result = handshake_handler.process_auth_response(welcome.session_id, &auth_response)
        .map_err(|e| TransportError::Session(e.to_string()))?; 

    let auth_result_frame = Frame::new(FrameType::AuthResult as u8, auth_result.encode());
    transport.send(auth_result_frame).await?; 
    tracing::debug!(
        session_id = welcome.session_id,
        "Sent AuthResult"
    );

    // 6. Checking the authentication status
    if auth_result.status != 0 {
        return Err(TransportError::Session(
            format!("Authentication failed with status: {}", auth_result.status)
        ));
    }

    // 7. Register the session in SessionManager
    let prefix_str = std::str::from_utf8(&hello.auth_data)
        .map_err(HandshakeError::InvalidSourcePrefixUtf8)?;    

    validate_address(prefix_str)
        .map_err(HandshakeError::InvalidSourcePrefixFormat)?;
    
    // The supervisor asserts `hot_credit > 0` when sizing the control lane,
    // and HotBuffer::new panics on zero. Reject it here, at the trust boundary.
    if limits.hot_credit == 0 {
        return Err(TransportError::Session(
            "ServerLimits.hot_credit must be > 0".to_string(),
        ));
    }
    let hot_capacity = limits.hot_credit as usize;

    let l2_state = Arc::new(SessionState::new(1));
    let (hot_tx, hot_rx) = HotBuffer::new(hot_capacity);

    let session_ctx = session_manager.register_session(
        welcome.session_id,
        welcome.session_token,
        limits,
        Arc::clone(&l2_state),
        prefix_str.to_string(),
        Arc::new(hot_tx),
    );
    
    tracing::debug!(
        session_id = welcome.session_id,
        "Registered new session"
    );

    // 8. Creating an endpoint bound to ServerSessionContext
    let endpoint = IPCEndpoint::from_authenticated_transport(transport, &session_ctx).await?;
    tracing::debug!(
        session_id = welcome.session_id,
        "Credit exchange completed"
    );    

    Ok((endpoint, session_ctx, hot_rx))
}

/// Helper function for reading frames during the handshake.
/// Automatically handles Ping frames (responding with Pong) and returns
/// the next meaningful frame (Hello, AuthResponse, etc.)
async fn recv_handshake_frame<S>(
    transport: &mut IPCFramedStream<S>
) -> Result<Frame, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    loop {
        let frame = transport.recv().await?
            .ok_or_else(|| TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "Connection closed during handshake",
            )))?;

        if frame.frame_type == FrameType::Ping as u8 {
            let response_timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let echo = PongEcho::from_ping_payload(&frame.payload, response_timestamp)
                .ok_or_else(|| {
                    TransportError::Session(
                        "malformed Ping payload during handshake".to_string(),
                    )
                })?;
            transport.send(build_pong_frame(echo)).await?;
            tracing::debug!("Replied with Pong during handshake");
            continue;
        }

        return Ok(frame);
    }
}

// ============================================================================
// Supervisor
// ============================================================================

/// Runs the read and write sides of the connection concurrently.
///
/// # Architecture
///
/// ```text
///                          ┌──────────────────────┐
///                          │ connection_token     │
///                          └───────┬──────────────┘
///                                  │
///                    ┌─────────────┼─────────────┐
///                    ▼             ▼             ▼
///               reader_loop   writer_actor   supervisor select
///                    │             ▲             │
///                    │  ControlTx  │             │
///                    └─────────────┘             │
///                                                │
///                       on any fatal: cancel token, join both
/// ```
///
/// 1. Create a bounded control channel (capacity = incoming `hot_credit`).
/// 2. Split the endpoint into `(reader, writer)`.
/// 3. Spawn the writer actor as a dedicated task.
/// 4. Run the reader loop on the supervisor's task.
/// 5. On reader exit (normal or error), cancel the connection token.
/// 6. Await the writer handle. The first error wins.
///
/// # Cancellation safety
///
/// Both tasks observe the same `connection_token`, so a fatal error in
/// either one tears the whole connection down deterministically. The
/// supervisor is itself cancel-safe: dropping it drops both halves, which
/// drops the underlying socket.
async fn run_connection_supervisor<S, B>(
    endpoint: IPCEndpoint<S>,
    session_ctx: Arc<ServerSessionContext>,
    ingress_bridge: Arc<B>,
    local_registry: Arc<LocalRegistry>,
    connection_token: CancellationToken,
    hot_buffer_rx: HotBufferReceiver,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: IngressBridge + 'static,
{
    // 1. Create the control channel.
    // Capacity is bounded by the incoming direction's hot_credit: the peer
    // may hold at most that many unacknowledged Data frames, each producing
    // at most one Ack command.
    let incoming_hot_credit = NonZeroUsize::new(session_ctx.limits().hot_credit as usize)
        .expect("hot_credit > 0 validated at handshake");
    let (ctrl_tx, ctrl_rx) =
        create_control_channel(incoming_hot_credit, connection_token.clone());

    // 2. Create the raw frame channel for SubscribeAck (0x22) and similar
    //    pre-encoded frames. SubscribeAckPayload contains `Bytes` and is not
    //    `Copy`, so it cannot go through ControlCommand (§13.5.3). Capacity
    //    bounded by hot_credit: the client may have at most that many
    //    Subscribe requests in-flight (§17.4), each producing one ack.
    let raw_frame_capacity = incoming_hot_credit.get();
    let (raw_frame_tx, raw_frame_rx) =
        create_generic_channel::<Frame>(raw_frame_capacity, connection_token.clone());

    // 3. Create the egress channel for subscription pump -> writer Data flow.
    //    Capacity bounded by outgoing hot_credit (§13.5.3).
    let outgoing_hot_credit = NonZeroUsize::new(session_ctx.limits().hot_credit as usize)
        .expect("hot_credit > 0 validated at handshake");
    let (egress_tx, egress_rx) = 
        create_egress_channel(outgoing_hot_credit, connection_token.clone());

    // Create the credit coalescer for batching CreditGrant returns (§13.5.2).
    let coalescer = Arc::new(CreditCoalescer::new());        

    // Shared outcome journal (§13.4.7): the dispatcher writes, the reader
    // classifies duplicates. One instance per direction, capacity = window.
    let outcome_journal = shared_outcome_journal(incoming_hot_credit.get());

    // 4. Create the SubscriptionBridge (per-connection). Owns binding lifecycle;
    //    Drop on teardown cancels all binding tokens (§17.5).
    let mut subscription_bridge = SubscriptionBridge::new(
        Arc::clone(&local_registry),
        egress_tx,
        session_ctx.clone(),
    );

    // 5. Split endpoint into reader + writer halves.
    let (reader, writer) = endpoint.split();

    // 6. Spawn the writer actor.
    // The writer owns the sole serialization point of the outgoing
    // direction (L2 §13.2). All outbound frames — control replies from the
    // reader and (later) egress Data from the Egress Bridge — flow through
    // it, which guarantees that `session_sequence` assignment order matches
    // write order.
    let writer_ctx = Arc::clone(&session_ctx);
    let writer_token = connection_token.clone();
    let writer_coalescer = Arc::clone(&coalescer);
    let max_retransmit = 5u32;

    let writer_handle = tokio::spawn(async move {
        writer_actor(
            writer, 
            ctrl_rx, 
            raw_frame_rx, 
            egress_rx, 
            writer_ctx, 
            writer_token,
            writer_coalescer,
            max_retransmit,
        ).await
    });

    // 7. Spawn the Ingress dispatcher — sole consumer of the Hot Buffer (§4.6).
    // The reader no longer touches the Ingress Bridge: it only classifies the
    // sequence number and stages the frame. All terminal outcomes, journal
    // writes and Ack/Drop publication live here.
    let dispatcher_handle = {
        let dispatcher_ctx = Arc::clone(&session_ctx);
        let dispatcher_bridge = Arc::clone(&ingress_bridge);
        let dispatcher_ctrl = ctrl_tx.clone();
        let dispatcher_token = connection_token.clone();
        let dispatcher_journal = Arc::clone(&outcome_journal);
        let dispatcher_coalescer = Arc::clone(&coalescer);
        let session_id = session_ctx.session_id();
        tokio::spawn(async move {
            IngressDispatcher::new(
                hot_buffer_rx,
                dispatcher_bridge,
                dispatcher_ctx,
                dispatcher_ctrl,
                dispatcher_token,
                session_id,
                dispatcher_journal,
                dispatcher_coalescer,
            )
            .run()
            .await
        })
    };    

    // 8. Run the reader loop inline on the supervisor task.
    // This keeps one task count lower than spawning both halves. The reader
    // is the more latency-sensitive side (it drives credit return and Ack
    // timing) so it gets the supervisor's own scheduler slot.
    let reader_result = reader_loop(
        reader,
        ctrl_tx,
        raw_frame_tx,
        Arc::clone(&session_ctx),
        connection_token.clone(),
        &mut subscription_bridge,
        &outcome_journal,
    ).await;

    // 9. Reader has exited. Cancel the connection token to wake the writer.
    // This is idempotent: if the reader exited because the token was
    // already cancelled (GC, peer Close), this is a no-op. If the reader
    // exited on a transport error, this is how the writer finds out.
    connection_token.cancel();

    // 9. Await the writer handle and combine outcomes.
    // Rule: a fatal transport error in either half is reported; an `Ok(())`
    // from one half never masks an error from the other.
    match writer_handle.await {
        Ok(writer_result) => match (&reader_result, &writer_result) {
            (Ok(()), Err(_)) => {
                tracing::error!(
                    session_id = session_ctx.session_id(),
                    "Writer task failed while reader exited cleanly"
                );
                writer_result
            }
            (Err(_), Ok(())) => reader_result,
            (Err(_), Err(_)) => {
                // Both failed — reader's error was the trigger, report it.
                reader_result
            }
            (Ok(()), Ok(())) => Ok(()),
        }
        Err(join_err) => {
            // Writer panicked or was cancelled by the runtime. This is a fatal
            // outcome: a clean reader exit must not mask it.
            tracing::error!(
                session_id = session_ctx.session_id(),
                error = %join_err,
                "Writer task panicked or was cancelled by the runtime"
            );
            match reader_result {
                Ok(()) => Err(TransportError::Internal(format!(
                    "writer task failed: {join_err}"
                ))),
                err => err,
            }
        }
    }
}

// ============================================================================
// Writer actor
// ============================================================================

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
async fn writer_actor<S>(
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
    let ack_timeout = std::time::Duration::from_millis(
        session_ctx.limits().ack_timeout_ms as u64,
    );
    let refresh_period = std::time::Duration::from_millis(
        session_ctx.limits().credit_refresh_interval_ms as u64,
    );
    // Check retransmissions 4 times per timeout window for responsiveness.
    let retransmit_check_period = ack_timeout / 4;

    let mut refresh_interval = tokio::time::interval(refresh_period);
    refresh_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut retransmit_interval = tokio::time::interval(retransmit_check_period);
    retransmit_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // Consume the first immediate tick from both intervals.
    refresh_interval.tick().await;
    retransmit_interval.tick().await;

    // Last published CreditGrant totals. Snapshots are idempotent (§7.3), so
    // re-publishing an unchanged value is legal — we only avoid pure noise.
    let mut last_published_hot: u64 = 0;
    let mut last_published_cold: u64 = 0;

    loop {
        tokio::select! {
            biased;

            // Shutdown: GC-driven, reader fatal, or explicit cancel.
            _ = connection_token.cancelled() => {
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
                        let dispatch_fut = dispatch_control_command(
                            &mut writer,
                            command,
                            session_ctx.as_ref(),
                        );
                        tokio::select! {
                            biased;
                            _ = connection_token.cancelled() => {
                                tracing::info!(
                                    session_id = session_ctx.session_id(),
                                    "Writer task cancelled during flush"
                                );
                                return Ok(());
                            }
                            result = dispatch_fut => {
                                if let Err(e) = result {
                                    tracing::error!(
                                        session_id = session_ctx.session_id(),
                                        error = %e,
                                        "Writer transport error"
                                    );
                                    connection_token.cancel();
                                    return Err(e);
                                }
                            }    
                        }
                    }
                    None => {
                        // Control channel closed: the reader dropped its
                        // ControlTx, which only happens when the reader is
                        // itself exiting. Drain anything left in the Pong
                        // lane and exit cleanly.
                        tracing::info!(
                            session_id = session_ctx.session_id(),
                            "Control channel closed, writer exiting"
                        );
                        return Ok(());
                    }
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

/// Translates a single `ControlCommand` into a wire frame and sends it.
///
/// All three command types are non-sequenced (L2 §13.1), so they go through
/// `send_raw_frame`: no `session_sequence` is consumed, no slot in
/// `UnackedBuffer` is reserved.
async fn dispatch_control_command<S>(
    writer: &mut IPCEndpointWriter<S>,
    command: ControlCommand,
    session_ctx: &ServerSessionContext,
) -> Result<(), TransportError>
where
    S: AsyncWrite + Unpin + Send,
{
    let frame = match command {
        ControlCommand::Ack { sequence } => {
            tracing::debug!(
                session_id = session_ctx.session_id(),
                sequence,
                "Sending Ack"
            );
            create_ack_frame(sequence)
        }
        ControlCommand::Drop { sequence, reason } => {
            tracing::debug!(
                session_id = session_ctx.session_id(),
                sequence,
                reason,
                "Sending Drop"
            );
            create_drop_frame(sequence, reason)
        }
        ControlCommand::Pong(echo) => {
            tracing::debug!(
                session_id = session_ctx.session_id(),
                original_ts = echo.original_timestamp,
                response_ts = echo.response_timestamp,
                "Sending Pong"
            );
            build_pong_frame(echo)
        }
    };
    writer.send_raw_frame(frame).await
}

// ============================================================================
// Reader task
// ============================================================================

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
async fn reader_loop<S>(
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
            handle_data_frame_reader(
                frame, 
                ctrl, 
                session_ctx, 
                outcome_journal,
            ).await
        }
        t if t == FrameType::Acknowledge as u8 => {
            handle_ack_frame(frame, session_ctx)
        }
        t if t == FrameType::Drop as u8 => {
            handle_drop_frame(frame, session_ctx)
        }
        t if t == FrameType::CreditGrant as u8 => {
            handle_credit_grant_frame(frame, session_ctx)
        }
        t if t == FrameType::Ping as u8 => {
            handle_ping_frame(frame, ctrl)
        }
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
            Err(ProtocolError::UnexpectedFrame(
                format!("0x{:02x}", frame.frame_type),
            ).into())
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
                .map_err(|e| TransportError::Session(format!(
                    "Control queue error on Drop (fatal until §13.6): {:?}", e
                )))?;
                return Err(ProtocolError::UnexpectedFrame(
                    "Client exceeded hot credit limit".into(),
                ).into());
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
                    ).into())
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
            )).into())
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
    let evidence = lock_journal(outcome_journal)
        .lookup(session_sequence);

    match evidence {
        Some(FrameOutcome::Delivered) => {
            // Re-send Ack (idempotent, no credit consumed).
            ctrl.try_send(ControlCommand::Ack { sequence: session_sequence })
                .map_err(|e| TransportError::Session(format!(
                    "Control queue error on duplicate Ack: {:?}", e
                )))?;
        }
        Some(FrameOutcome::Dropped { reason }) => {
            // Re-send Drop with original reason (idempotent, no credit consumed).
            ctrl.try_send(ControlCommand::Drop {
                sequence: session_sequence,
                reason,
            })
            .map_err(|e| TransportError::Session(format!(
                "Control queue error on duplicate Drop: {:?}", e
            )))?;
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
/// Removes the matching frame from our `UnackedBuffer` and replenishes one
/// outgoing credit. Idempotent: a duplicate Ack for an already-acknowledged
/// sequence is silently ignored.
fn handle_ack_frame(
    frame: &Frame,
    session_ctx: &ServerSessionContext,
) -> Result<(), TransportError> {
    if frame.payload.len() < 8 {
        return Err(TransportError::Session(
            "Malformed Acknowledge frame (too short)".to_string(),
        ));
    }

    let mut payload = frame.payload.clone();
    let ack_seq = payload.get_u64_le();

    // `acknowledge` removes the frame from UnackedBuffer and replenishes
    // one outgoing credit.
    if session_ctx.outgoing_unacked_buffer().acknowledge(ack_seq) {
        session_ctx.outgoing_credit_pool().replenish();
        tracing::debug!(
            session_id = session_ctx.session_id(),
            ack_seq,
            "Acknowledged outgoing frame"
        );
    } else {
        tracing::warn!(
            session_id = session_ctx.session_id(),
            ack_seq,
            "Received Ack for unknown or already acknowledged sequence"
        );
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
                drop_seq, reason_code,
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
                ProtocolError::UnexpectedFrame(
                    format!("credit grant conservativeness: {}", reason),
                ),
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
fn handle_ping_frame(
    frame: &Frame,
    ctrl: &ControlTx,
) -> Result<(), TransportError> {
    let response_timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    match PongEcho::from_ping_payload(&frame.payload, response_timestamp) {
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
