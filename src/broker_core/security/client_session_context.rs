// arcella-broker/src/broker_core/security/client_session_context.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

use std::sync::Arc;

use super::{SessionContext, SessionContextInner};
use crate::broker_core::l2::{
    CreditManager, 
    CreditPool, 
    DeliveryFailureSink,
    DropCooldownTracker,
    HotBufferSender,
    SessionState, 
    UnackedBuffer, 
};
use crate::protocol::ServerLimits;

/// Client-side session context.
///
/// Extends the base `SessionContextInner` with client-specific details.
/// Unlike the server context, the client:
/// - Is not registered in `SessionManager`
/// - Does not manage timeouts of other sessions
/// - Decides for itself when to close the connection
///
/// # Lifecycle
///
/// Created after a successful handshake and destroyed when the
/// connection is dropped (Drop).
///
/// # Example
///
/// ```rust,ignore
/// let client_ctx = ClientSessionContext::new(
///     welcome.session_id,
///     welcome.session_token,
///     welcome.limits,
///     server_credits,
/// );
/// let endpoint = IPCEndpoint::with_session_context(transport, &client_ctx);
/// ```
#[derive(Debug)]
pub struct ClientSessionContext {
    /// Common core of the session context.
    pub inner: SessionContextInner,

    // Client-specific details may be added in the future:
    // - Statistics of sent/received frames
    // - Retry policy settings
    // - Callback channels for delivering incoming messages
}

impl ClientSessionContext {
    /// Creates a new client-side session context.
    ///
    /// # Arguments
    ///
    /// * `session_id` — the session identifier from `Welcome`.
    /// * `session_token` — the token from `Welcome`.
    /// * `limits` — the limits from `Welcome`.
    /// * `hot_buffer_sender` — sender half of the HotBuffer for incoming frames.
    pub fn new(
        session_id: u64,
        session_token: [u8; 32],
        limits: ServerLimits,
        hot_buffer_sender: Arc<HotBufferSender>,
    ) -> Self {
        // The client creates its own SessionState with an initial value of 1
        let l2_state = Arc::new(SessionState::new(1));

        // L2 §8.1.1, §8.4.3: the outgoing window exists from the moment Welcome
        // is received and equals hot_credit. CreditGrant is a reconciliation
        // snapshot and never fills it. Seeding the pool with 0 would close the
        // window permanently: CreditPool::new(0) also sets limit = 0, and
        // replenish() is capped at the limit.
        let outgoing_credits = limits.hot_credit;

        Self {
            inner: SessionContextInner::new(
                session_id,
                session_token,
                limits,
                l2_state,
                outgoing_credits, // outgoing_credits
                hot_buffer_sender,
            ),
        }

    }
}

// Delegating trait methods to `inner`
impl SessionContext for ClientSessionContext {
    #[inline]
    fn session_id(&self) -> u64 { self.inner.session_id }

    #[inline]
    fn l2_state(&self) -> &Arc<SessionState> { &self.inner.l2_state }

    #[inline]
    fn outgoing_unacked_buffer(&self) -> &Arc<UnackedBuffer> {
        &self.inner.outgoing_unacked_buffer
    }

    #[inline]
    fn outgoing_credit_pool(&self) -> &Arc<CreditPool> {
        &self.inner.outgoing_credit_pool
    }
    
    #[inline]
    fn outgoing_delivery_failure_sink(&self) -> &Arc<DeliveryFailureSink> {
        self.inner.outgoing_delivery_failure_sink()
    }

    #[inline]
    fn outgoing_drop_cooldown(&self) -> &DropCooldownTracker {
        self.inner.outgoing_drop_cooldown()
    }

    #[inline]
    fn incoming_hot_buffer_sender(&self) -> &Arc<HotBufferSender> {
        self.inner.incoming_hot_buffer_sender()
    }    

    #[inline]
    fn incoming_credit_manager(&self) -> &CreditManager {
        &self.inner.incoming_credit_manager
    }

    #[inline]
    fn limits(&self) -> &ServerLimits { &self.inner.limits }

    fn source_prefix(&self) -> &str {
        ""
    }

    #[inline]
    fn touch(&self) { self.inner.touch() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker_core::l2::HotBuffer;

    /// Regression: a zero-seeded outgoing pool left the window closed forever,
    /// because in v3 CreditGrant no longer fills it (§8.4.3).
    #[test]
    fn outgoing_window_is_open_from_construction() {
        let limits = ServerLimits { hot_credit: 7, ..ServerLimits::default() };
        let (hot_tx, _hot_rx) = HotBuffer::new(limits.hot_credit as usize);
        let ctx = ClientSessionContext::new(1, [0xBB; 32], limits, Arc::new(hot_tx));

        assert_eq!(ctx.outgoing_credit_pool().available(), 7);
        assert_eq!(ctx.outgoing_credit_pool().limit(), 7);
        assert_eq!(ctx.outgoing_unacked_buffer().capacity(), 7);
        assert!(ctx.can_send_data());
    }
}
