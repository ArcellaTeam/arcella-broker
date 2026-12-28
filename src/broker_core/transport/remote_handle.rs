// arcella-broker/src/broker_core/transport/remote_handle.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

//! Remote handle for IPC egress.
//!
//! This module defines `RemoteHandle`, a transport-layer primitive that
//! encapsulates the egress command queue and the authenticated session context.
//! It lives in `broker_core::transport` to avoid circular dependencies:
//! `ResolvedEndpoint` (also in `broker_core::transport`) needs to reference
//! this type for hybrid routing, and `broker_core` must not depend on `client`.

use std::sync::Arc;

use crate::broker_core::security::{ClientSessionContext, SessionContext};

use super::ipc::EgressTx;

/// Handle for sending messages to a remote broker via IPC.
///
/// Encapsulates the egress command queue and the authenticated session context.
/// The client owns only the boundary for enqueuing commands; the actual
/// serialization and socket write are performed by the writer actor owned
/// by the reader/writer tasks.
///
/// # Lifecycle
/// Created during IPC handshake and stored in `BrokerClient.remote`.
/// Cloned into `UnifiedPublisher` instances for hybrid routing.
/// Dropped when the client disconnects or the session is terminated.
#[derive(Debug, Clone)]
pub struct RemoteHandle {
    /// Sender half of the bounded egress channel.
    /// Used to enqueue Data frames for the writer actor.
    pub(crate) egress_tx: EgressTx,

    /// Authenticated session context shared with the reader/writer tasks.
    /// Provides access to L2 state, credits, and session metadata.
    pub(crate) session_ctx: Arc<ClientSessionContext>,
}

impl RemoteHandle {
    /// Creates a new remote handle.
    pub fn new(egress_tx: EgressTx, session_ctx: Arc<ClientSessionContext>) -> Self {
        Self {
            egress_tx,
            session_ctx,
        }
    }

    /// Returns a reference to the session context.
    #[inline]
    pub fn session_ctx(&self) -> &Arc<ClientSessionContext> {
        &self.session_ctx
    }

    /// Checks if the underlying egress channel is still open and the session is not broken.
    #[inline]
    pub fn is_active(&self) -> bool {
        !self.egress_tx.is_closed() && !self.session_ctx.l2_state().is_broken()
    }
}
