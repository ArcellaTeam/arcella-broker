// arcella-broker/src/broker_core/transport/endpoint.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

use std::sync::Arc;

use crate::protocol::Message;

use super::InMemoryEndpoint;
use super::RemoteHandle;
use super::TransportResult;

/// A type-safe, type-erased (via Arc) wrapper over a concrete
/// `Endpoint` implementation.
///
/// # Role in broker optimization
/// The broker client (`Publisher`) requests a `ResolvedEndpoint` once on the first
/// access to an address, then caches it. This allows subsequent
/// `send` calls to operate on the "hot path" (O(1)), bypassing the expensive lookup in
/// `LocalRegistry` (Radix trees or wildcard rule scanning).
///
/// # Hybrid Routing (Stage 7+, requires "ipc" feature)
/// When compiled with the "ipc" feature, supports both in-memory delivery
/// and remote IPC forwarding. The variant is determined at resolution time
/// by `BrokerClient::route()`. Without the feature, this is a simple
/// newtype wrapper over `InMemoryEndpoint` for zero-cost abstraction.
#[derive(Clone)]
pub struct ResolvedEndpoint {
    inner: ResolvedEndpointInner,
}

// Internal representation: enum only when IPC is available,
// otherwise direct InMemoryEndpoint to avoid unused enum overhead.
#[derive(Clone)]
enum ResolvedEndpointInner {
    /// In-process delivery via shared memory channels.
    Local(Arc<InMemoryEndpoint>),

    /// Cross-process delivery via IPC egress queue.
    /// Only available when compiled with the "ipc" feature.
    #[cfg(all(feature = "ipc", unix))]
    Remote(RemoteHandle),
}

impl ResolvedEndpoint {
    /// Creates a new local wrapper over the resolved delivery point.
    pub(crate) fn new_local(endpoint: InMemoryEndpoint) -> Self {
        Self {
            inner: ResolvedEndpointInner::Local(Arc::new(endpoint)),
        }
    }

    /// Creates a new remote wrapper for IPC forwarding.
    /// Only available when compiled with the "ipc" feature.
    #[cfg(all(feature = "ipc", unix))]
    pub(crate) fn new_remote(handle: RemoteHandle) -> Self {
        Self {
            inner: ResolvedEndpointInner::Remote(handle),
        }
    }    
    
    /// Delegates message sending to the inner `Endpoint` implementation.
    ///
    /// For `Local`: delivers directly to the in-memory channel.
    /// For `Remote`: enqueues the message into the bounded egress channel
    /// for the writer actor to serialize and transmit.
    pub async fn send(&self, message: Message) -> TransportResult<()> {
        match &self.inner {
            ResolvedEndpointInner::Local(ep) => ep.send(message).await,

            #[cfg(all(feature = "ipc", unix))]
            ResolvedEndpointInner::Remote(handle) => {
                // Basic remote send plumbing.
                // Full batching and credit-aware flow control will be implemented
                // in UnifiedPublisher and Writer integration.
                let address = message.address.clone();
                handle.egress_tx
                    .send_data(address, vec![message])
                    .await
                    .map_err(|_| super::TransportError::ConnectionClosed)
            }
        }
    }
    
    /// Delegates the validity check to the inner implementation.
    ///
    /// For `Local`: checks slot version and channel liveness.
    /// For `Remote`: checks if the egress channel is still open.
    pub fn is_valid(&self) -> bool {
        match &self.inner {
            ResolvedEndpointInner::Local(ep) => ep.is_valid(),

            #[cfg(all(feature = "ipc", unix))]
            ResolvedEndpointInner::Remote(handle) => handle.is_active(),
        }
    }
}
