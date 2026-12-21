// arcella-broker/src/broker_core/l2/ingress_dispatcher.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

//! Ingress Dispatcher — dedicated sequential task for processing incoming Data frames.
//!
//! # Architectural Role (L2 §4.6, §8.6, §10.2)
//!
//! The Ingress Dispatcher is the **sole consumer** of the Hot Buffer. It runs as a
//! dedicated Tokio task, extracting frames in FIFO order and invoking the Ingress Bridge
//! for L3 delivery.
//!
//! ## Key Invariants
//!
//! 1. **Terminal extraction**: Once popped from Hot Buffer, a frame is never returned.
//! 2. **FIFO processing**: Order of extraction = order of arrival.
//! 3. **Single consumer**: Only this task accesses the receiver half of Hot Buffer.
//! 4. **Non-blocking control**: Ack/Drop published via `try_send` to control-lane.
//! 5. **No waiting on writer**: Never awaits Frame Writer or control queue capacity.
//!
//! ## Flow
//!
//! ```text
//! Hot Buffer (pop) → Ingress Bridge (process) → Outcome Journal (record)
//!                                              ↓
//!                                    last_resolved advanced (§13.4.7)
//!                                              ↓
//!                                    Control-lane (try_send Ack/Drop)
//! ```

use std::sync::Arc;
use tokio_util::sync::CancellationToken;

use crate::broker_core::{IngressBridge, IngressResult};
use crate::broker_core::security::SessionContext;
use crate::broker_core::transport::{ControlTx, ControlCommand, CreditCoalescer};

use super::hot_buffer::{HotBufferReceiver, BufferedFrame};
use super::outcome_journal::{lock_journal, FrameOutcome, SharedOutcomeJournal};

/// Ingress Dispatcher — processes incoming Data frames from Hot Buffer.
///
/// # Ownership
///
/// - **Hot Buffer Receiver**: Moved into this struct at creation. No other task
///   may access it.
/// - **Outcome Journal**: Shared with the Frame reader, which classifies duplicates
///   (§13.4.4). This task is the sole writer; the reader only looks up. The critical
///   section contains no `await`.
/// - **Control Tx**: Cloned handle for publishing Ack/Drop commands.
///
/// # Lifecycle
///
/// Runs until:
/// - Hot Buffer sender is dropped (normal teardown).
/// - Cancellation token is triggered (shutdown).
/// - Fatal error occurs (bridge panic, etc.).
pub struct IngressDispatcher<B, C>
where
    B: IngressBridge,
    C: SessionContext + ?Sized,
{
    hot_buffer_rx: HotBufferReceiver,
    outcome_journal: SharedOutcomeJournal,
    ingress_bridge: Arc<B>,
    session_ctx: Arc<C>,
    ctrl_tx: ControlTx,
    cancellation_token: CancellationToken,
    session_id: u64,
    coalescer: Arc<CreditCoalescer>,
}

impl<B, C> IngressDispatcher<B, C>
where
    B: IngressBridge + 'static,
    C: SessionContext + ?Sized + 'static,
{
    /// Creates a new Ingress Dispatcher.
    pub fn new(
        hot_buffer_rx: HotBufferReceiver,
        ingress_bridge: Arc<B>,
        session_ctx: Arc<C>,
        ctrl_tx: ControlTx,
        cancellation_token: CancellationToken,
        session_id: u64,
        outcome_journal: SharedOutcomeJournal,
        coalescer: Arc<CreditCoalescer>,
    ) -> Self {
        Self {
            hot_buffer_rx,
            outcome_journal,
            ingress_bridge,
            session_ctx,
            ctrl_tx,
            cancellation_token,
            session_id,
            coalescer,
        }
    }

    /// Runs the dispatcher loop.
    pub async fn run(mut self) {
        tracing::info!(
            session_id = self.session_id,
            "Ingress Dispatcher started"
        );

        loop {
            tokio::select! {
                biased;

                // Shutdown signal
                _ = self.cancellation_token.cancelled() => {
                    // Frames still staged, plus the one being processed, are covered
                    // by last_received but not resolved. Per §8.6.6 they are either
                    // drained or treated as lost with explicit Resume semantics
                    // (§13.7, Stage 11). This is NOT a protocol violation.
                    tracing::info!(
                        session_id = self.session_id,
                        "Ingress Dispatcher cancelled"
                    );
                    break;
                }

                // Extract next frame from Hot Buffer
                frame_opt = self.hot_buffer_rx.pop() => {
                    match frame_opt {
                        Some(frame) => {
                            self.process_frame(frame).await;
                        }
                        None => {
                            // Hot Buffer sender dropped — normal teardown
                            tracing::info!(
                                session_id = self.session_id,
                                "Hot Buffer closed, dispatcher exiting"
                            );
                            break;
                        }
                    }
                }
            }
        }

        tracing::info!(
            session_id = self.session_id,
            "Ingress Dispatcher terminated"
        );
    }

    /// Processes a single frame extracted from the Hot Buffer.
    async fn process_frame(&mut self, frame: BufferedFrame) {
        let session_sequence = frame.session_sequence;
        let address = frame.address;

        tracing::debug!(
            session_id = self.session_id,
            session_sequence,
            address = %String::from_utf8_lossy(&address),
            "Dispatcher processing frame"
        );

        // Invoke Ingress Bridge for L3 delivery.
        let ingress_result = self.ingress_bridge
            .process(&address, &frame.messages_raw, self.session_ctx.as_ref())
            .await;

        // Determine outcome and control command
        let (outcome, ctrl_cmd) = match ingress_result {
            IngressResult::Accepted => {
                tracing::debug!(
                    session_id = self.session_id,
                    session_sequence,
                    "Frame delivered to L3"
                );
                (
                    FrameOutcome::Delivered,
                    ControlCommand::Ack { sequence: session_sequence },
                )
            }
            IngressResult::AddressBlocked => {
                // TODO (Stage 10): Cold pool integration
                tracing::warn!(
                    session_id = self.session_id,
                    session_sequence,
                    "Address blocked, cold pool not implemented; dropping frame"
                );
                (
                    FrameOutcome::Dropped { reason: 1 }, // buffer_overflow
                    ControlCommand::Drop { sequence: session_sequence, reason: 1 },
                )
            }
            IngressResult::Rejected(reason) => {
                tracing::warn!(
                    session_id = self.session_id,
                    session_sequence,
                    reason = %reason,
                    "Ingress Bridge rejected frame"
                );
                (
                    FrameOutcome::Dropped { reason: 2 }, // address_removed
                    ControlCommand::Drop { sequence: session_sequence, reason: 2 },
                )
            }
        };

        // Record outcome in journal (for duplicate handling)
        lock_journal(&self.outcome_journal).record(session_sequence, outcome);

        // Advance the terminal-decision watermark
        self.session_ctx
            .l2_state()
            .advance_last_resolved(session_sequence);

        // Return the hot credit to the local CreditManager so the server can
        // accept new incoming frames. This is distinct from the CreditGrant
        // snapshot sent to the peer (§9.2, §9.4).
        self.session_ctx.incoming_credit_manager().hot().replenish();

        // Authoritative `total_returned(hot)` increment (§8.4.6): this IS the
        // primary outcome moment. The counter lives in CreditManager and is
        // read by the writer at snapshot publication time.
        self.session_ctx.incoming_credit_manager().record_hot_return();

        // Wake the writer so it publishes a fresh CreditGrant snapshot.
        // The coalescer carries no amounts — only the wake signal.
        self.coalescer.signal_hot_return();

        // Publish control command (non-blocking)
        if let Err(e) = self.ctrl_tx.try_send(ctrl_cmd) {
            tracing::error!(
                session_id = self.session_id,
                session_sequence,
                error = ?e,
                "Failed to publish control command; tearing the connection down"
            );
            // §13.5.4: fatal condition
            self.session_ctx.l2_state().mark_broken();
            self.cancellation_token.cancel();
        }
    }

    /// Looks up the outcome for a given sequence number (diagnostics only).
    ///
    /// Uses `peek`, not `lookup`: `outcome_journal_misses` is defined over duplicate
    /// classification (§15.3) and must not be polluted by diagnostic reads.
    pub fn lookup_outcome(&self, sequence: u64) -> Option<FrameOutcome> {
        lock_journal(&self.outcome_journal).peek(sequence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use crate::broker_core::l2::hot_buffer::HotBuffer;
    use crate::broker_core::l2::outcome_journal::shared_outcome_journal;
    use crate::broker_core::l2::{
        CreditManager,
        CreditPool,
        DeliveryFailureSink,
        DropCooldownTracker,
        HotBufferSender,
        SessionState,
        UnackedBuffer,
    };
    use crate::broker_core::transport::create_control_channel;
    use crate::protocol::ServerLimits;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Stable session stub. Every accessor must return the same instance:
    // the dispatcher publishes watermarks through `l2_state()`, so a fresh
    // object per call would silently discard them.
    struct MockSessionContext {
        l2_state: Arc<SessionState>,
        unacked: Arc<UnackedBuffer>,
        pool: Arc<CreditPool>,
        hot_tx: Arc<HotBufferSender>,
        credits: CreditManager,
        limits: ServerLimits,
        outgoing_delivery_failure_sink: Arc<DeliveryFailureSink>,
        outgoing_drop_cooldown: DropCooldownTracker,
    }

    impl MockSessionContext {
        fn new() -> Self {
            let limits = ServerLimits::default();
            // The stub never stages: the receiver half is dropped on purpose,
            // tests drive their own HotBuffer.
            let (hot_tx, _hot_rx) = HotBuffer::new(1);
            let hot_credit = limits.hot_credit as usize;
            let drop_cooldown_ms = limits.drop_cooldown_ms;
            Self {
                l2_state: Arc::new(SessionState::new(1)),
                unacked: Arc::new(UnackedBuffer::new(hot_credit)),
                pool: Arc::new(CreditPool::new(limits.hot_credit)),
                hot_tx: Arc::new(hot_tx),
                credits: CreditManager::new(&limits),
                limits,
                outgoing_delivery_failure_sink: Arc::new(DeliveryFailureSink::new(hot_credit.max(1))),
                outgoing_drop_cooldown: DropCooldownTracker::new(drop_cooldown_ms),
            }
        }
    }

    impl SessionContext for MockSessionContext {
        fn session_id(&self) -> u64 { 1 }
        fn l2_state(&self) -> &Arc<SessionState> { &self.l2_state }
        fn outgoing_unacked_buffer(&self) -> &Arc<UnackedBuffer> { &self.unacked }
        fn outgoing_credit_pool(&self) -> &Arc<CreditPool> { &self.pool }
        fn outgoing_delivery_failure_sink(&self) -> &Arc<DeliveryFailureSink> { &self.outgoing_delivery_failure_sink }
        fn outgoing_drop_cooldown(&self) -> &DropCooldownTracker { &self.outgoing_drop_cooldown }        
        fn incoming_hot_buffer_sender(&self) -> &Arc<HotBufferSender> { &self.hot_tx }
        fn incoming_credit_manager(&self) -> &CreditManager { &self.credits }
        fn limits(&self) -> &ServerLimits { &self.limits }
        fn source_prefix(&self) -> &str { "mock:prefix" }
        fn touch(&self) {}
        fn can_send_data(&self) -> bool { self.pool.available() > 0 && !self.unacked.is_full() }
        fn in_flight_count(&self) -> usize { self.unacked.len() }
    }

    // A result factory instead of a stored value: keeps the stub independent
    // of whether `IngressResult` implements `Clone`.
    struct MockBridge {
        call_count: AtomicUsize,
        make_result: fn() -> IngressResult,
    }

    impl MockBridge {
        fn new(make_result: fn() -> IngressResult) -> Self {
            Self { call_count: AtomicUsize::new(0), make_result }
        }
    }

    impl IngressBridge for MockBridge {
        fn process<'a, C>(
            &'a self,
            _address: &'a Bytes,
            _messages_raw: &'a Bytes,
            _session_ctx: &'a C,
        ) -> impl std::future::Future<Output = IngressResult> + Send + 'a
        where
            C: SessionContext + ?Sized,
        {
            self.call_count.fetch_add(1, Ordering::SeqCst);
            async { (self.make_result)() }
        }
    }

    #[tokio::test]
    async fn test_dispatcher_processes_frames() {
        let (sender, receiver) = HotBuffer::new(10);
        let bridge = Arc::new(MockBridge::new(|| IngressResult::Accepted));
        let ctx = Arc::new(MockSessionContext::new());
        let token = CancellationToken::new();
        let (ctrl_tx, mut ctrl_rx) = create_control_channel(
            std::num::NonZeroUsize::new(10).unwrap(),
            token.clone(),
        );

        let dispatcher = IngressDispatcher::new(
            receiver,
            bridge.clone(),
            ctx.clone(),
            ctrl_tx,
            token.clone(),
            1,
            shared_outcome_journal(10),
            Arc::new(CreditCoalescer::new()),
        );

        // Spawn dispatcher
        let handle = tokio::spawn(async move { dispatcher.run().await });

        // The reader stages the frame first: last_resolved must never overtake
        // last_received (SessionState invariant).
        ctx.l2_state().advance_last_received(1);
        sender.try_push(BufferedFrame {
            session_sequence: 1,
            address: Bytes::from("test:addr"),
            messages_raw: Bytes::from("payload"),
        }).expect("staging must accept the frame");

        // Wait for control command
        let cmd = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            ctrl_rx.recv()
        ).await.expect("timeout").expect("no command");

        assert!(matches!(cmd, ControlCommand::Ack { sequence: 1 }));
        assert_eq!(bridge.call_count.load(Ordering::SeqCst), 1);
        assert_eq!(ctx.l2_state().last_resolved_sequence(), 1);

        // Shutdown
        token.cancel();
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_dispatcher_handles_blocked_address() {
        let (sender, receiver) = HotBuffer::new(10);
        let bridge = Arc::new(MockBridge::new(|| IngressResult::AddressBlocked));
        let ctx = Arc::new(MockSessionContext::new());
        let token = CancellationToken::new();
        let (ctrl_tx, mut ctrl_rx) = create_control_channel(
            std::num::NonZeroUsize::new(10).unwrap(),
            token.clone(),
        );

        let dispatcher = IngressDispatcher::new(
            receiver,
            bridge,
            ctx.clone(),
            ctrl_tx,
            token.clone(),
            1,
            shared_outcome_journal(10),
            Arc::new(CreditCoalescer::new()),
        );

        let handle = tokio::spawn(async move { dispatcher.run().await });

        ctx.l2_state().advance_last_received(5);
        sender.try_push(BufferedFrame {
            session_sequence: 5,
            address: Bytes::from("blocked:addr"),
            messages_raw: Bytes::from("payload"),
        }).expect("staging must accept the frame");

        let cmd = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            ctrl_rx.recv()
        ).await.expect("timeout").expect("no command");

        assert!(matches!(cmd, ControlCommand::Drop { sequence: 5, reason: 1 }));
        assert_eq!(ctx.l2_state().last_resolved_sequence(), 5);

        token.cancel();
        handle.await.unwrap();
    }

    /// The outcome must be visible to the reader through the shared journal,
    /// and the staging interval must collapse once the frame is resolved.
    #[tokio::test]
    async fn outcome_is_published_to_the_shared_journal() {
        let (sender, receiver) = HotBuffer::new(4);
        let bridge = Arc::new(MockBridge::new(|| IngressResult::Accepted));
        let ctx = Arc::new(MockSessionContext::new());
        let token = CancellationToken::new();
        let (ctrl_tx, mut ctrl_rx) = create_control_channel(
            std::num::NonZeroUsize::new(4).unwrap(),
            token.clone(),
        );
        let journal = shared_outcome_journal(4);

        let dispatcher = IngressDispatcher::new(
            receiver, bridge, ctx.clone(), ctrl_tx, token.clone(), 1,
            journal.clone(),
            Arc::new(CreditCoalescer::new()),
        );
        let handle = tokio::spawn(async move { dispatcher.run().await });

        ctx.l2_state().advance_last_received(1);
        sender.try_push(BufferedFrame {
            session_sequence: 1,
            address: Bytes::from("test:addr"),
            messages_raw: Bytes::from("payload"),
        }).expect("staging must accept the frame");

        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            ctrl_rx.recv()
        ).await.expect("timeout").expect("no command");

        assert_eq!(
            lock_journal(&journal).peek(1),
            Some(FrameOutcome::Delivered)
        );
        // Diagnostics must not inflate `outcome_journal_misses`.
        assert_eq!(lock_journal(&journal).misses(), 0);

        token.cancel();
        handle.await.unwrap();
    }

    /// A lost Ack/Drop would pin the peer's UnackedBuffer slot forever, so a
    /// failed publication is fatal (§13.5.4), not a logged-and-ignored event.
    #[tokio::test]
    async fn control_lane_failure_is_fatal() {
        let (sender, receiver) = HotBuffer::new(4);
        let bridge = Arc::new(MockBridge::new(|| IngressResult::Accepted));
        let ctx = Arc::new(MockSessionContext::new());
        let token = CancellationToken::new();
        let (ctrl_tx, ctrl_rx) = create_control_channel(
            std::num::NonZeroUsize::new(1).unwrap(),
            token.clone(),
        );
        // Writer actor is gone: try_send returns Disconnected.
        drop(ctrl_rx);

        let journal = shared_outcome_journal(4);
        let dispatcher = IngressDispatcher::new(
            receiver, bridge, ctx.clone(), ctrl_tx, token.clone(), 1,
            journal.clone(),
            Arc::new(CreditCoalescer::new()),
        );
        let handle = tokio::spawn(async move { dispatcher.run().await });

        ctx.l2_state().advance_last_received(1);
        sender.try_push(BufferedFrame {
            session_sequence: 1,
            address: Bytes::from("test:addr"),
            messages_raw: Bytes::from("payload"),
        }).expect("staging must accept the frame");

        tokio::time::timeout(std::time::Duration::from_millis(100), token.cancelled())
            .await
            .expect("control-lane failure must tear the connection down");
        assert!(ctx.l2_state().is_broken());

        // The frame itself was resolved: only the notification is lost, and the
        // peer recovers it via Resume (§13.7).
        assert_eq!(ctx.l2_state().last_resolved_sequence(), 1);
        assert_eq!(lock_journal(&journal).peek(1), Some(FrameOutcome::Delivered));

        handle.await.unwrap();
    }
}
