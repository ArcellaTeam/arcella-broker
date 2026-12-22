// arcella-broker/src/server/connection_handler.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

use std::num::NonZeroUsize;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

use crate::broker_core::IngressBridge;
use crate::broker_core::l2::{
    HotBufferReceiver,
    IngressDispatcher, 
    shared_outcome_journal,
};
use crate::broker_core::registry::LocalRegistry;
use crate::broker_core::security::{
    HandshakeHandler, 
    SessionContext, 
    ServerSessionContext, 
    SessionManager,
};
use crate::broker_core::transport::{
    create_control_channel, 
    create_egress_channel,
    create_generic_channel,
    CreditCoalescer,
    IPCEndpoint, 
    TransportError,
};
use crate::protocol::Frame;

use super::{
    SubscriptionBridge,
    perform_handshake,
    writer_actor,
    reader_loop,
};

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
    let _dispatcher_handle = {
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
