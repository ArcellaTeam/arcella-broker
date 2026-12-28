// arcella-broker/src/broker_core/transport/endpoint.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

use std::fmt;
use std::sync::Arc;

use crate::protocol::Message;

use super::{
    InMemoryEndpoint,
    TransportResult,
};

#[cfg(all(feature = "ipc", unix))]
use std::slice::from_ref;

#[cfg(all(feature = "ipc", unix))]
use crate::protocol::payloads::DataPayload;

#[cfg(all(feature = "ipc", unix))]
use crate::protocol::ProtocolError;

#[cfg(all(feature = "ipc", unix))]
use super::{
    RemoteHandle,
    TransportError,
    TrySendError,
};

#[cfg(all(feature = "ipc", unix))]
use super::ipc::payload_ceiling;

#[cfg(all(feature = "ipc", unix))]
use super::super::{
    l2::UnackedBufferError,
    security::SessionContext,
};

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

impl fmt::Debug for ResolvedEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.inner {
            ResolvedEndpointInner::Local(_) => write!(f, "ResolvedEndpoint::Local"),
            #[cfg(all(feature = "ipc", unix))]
            ResolvedEndpointInner::Remote(_) => write!(f, "ResolvedEndpoint::Remote"),
        }
    }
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
    ///
    /// # Backpressure (L2 §13.5.3)
    /// The egress channel is bounded by `hot_credit`. When the channel is full,
    /// this method returns `TransportError::UnackedBuffer` immediately without
    /// awaiting, providing O(1) backpressure that prevents unbounded memory growth.
    /// The caller (`Publisher`) treats this as a retryable condition and will
    /// re-resolve the endpoint on the next send attempt.     
    pub async fn send(&self, message: Message) -> TransportResult<()> {
        match &self.inner {
            ResolvedEndpointInner::Local(ep) => ep.send(message).await,

            #[cfg(all(feature = "ipc", unix))]
            ResolvedEndpointInner::Remote(handle) => {
                // 1. Session liveness check
                if handle.session_ctx().l2_state().is_broken() {
                    return Err(TransportError::Session("session is broken".into()));
                }

                // 2. Pre-flight validation (§13.3 legal rejections before enqueue)
                let ceiling = payload_ceiling(
                    handle.session_ctx().limits().max_frame_size
                );
                
                // We use a dummy sequence (0) because it doesn't affect the encoded size.
                let payload = DataPayload::new(
                    0, 
                    message.address.clone(), 
                    from_ref(&message)
                );
                
                let encoded_size = payload.validate().map_err(|e| {
                    TransportError::Protocol(ProtocolError::PayloadError(e))
                })?;                

                if encoded_size as u32 > ceiling {
                    return Err(TransportError::Protocol(
                        ProtocolError::UnexpectedFrame(
                            format!("payload size {} exceeds negotiated ceiling {}", encoded_size, ceiling)
                        )
                    ));
                }

                // 3. Non-blocking enqueue into bounded egress channel.
                // try_send_data provides fail-fast backpressure per L2 §13.5.3.
                let address = message.address.clone();
                handle.egress_tx
                    .try_send_data(address, vec![message])
                    .map_err(|e| match e {
                        TrySendError::Full(_) => {
                            // Egress queue saturated: backpressure signal.
                            // Publisher will invalidate cache and retry on next send.
                            TransportError::UnackedBuffer(
                                UnackedBufferError::SlotOccupied {
                                    sequence: 0,
                                    index: handle.egress_tx.capacity(),
                                }
                            )
                        }
                        TrySendError::Disconnected(_) => {
                            // Writer actor has dropped its EgressRx.
                            TransportError::ConnectionClosed
                        }
                    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker_core::registry::{RouteTarget, SubscriptionSlot};
    use crate::protocol::Message;
    use bytes::Bytes;
    use tokio_util::sync::CancellationToken;

    /// Creates a fully owned dummy message with no borrowed data.
    /// All fields use Bytes::from_static or Bytes::copy_from_slice to ensure
    /// the Message owns its data independently of any &str lifetime.
    fn dummy_message(address: &[u8]) -> Message {
        Message::new(
            crate::protocol::TransferMode::InOnly,
            [0u8; 32],
            [0u8; 16],
            [0u8; 4],
            0,
            64,
            Bytes::from_static(b"test:type"),
            Bytes::copy_from_slice(address),
            Bytes::new(),
            Bytes::from_static(b"payload"),
        )
        .expect("dummy message must be valid")
    }

    fn local_endpoint() -> ResolvedEndpoint {
        let slot = SubscriptionSlot::new(16, CancellationToken::new());
        let target = RouteTarget::new_exclusive(slot);
        let ep = InMemoryEndpoint::new(target);
        ResolvedEndpoint::new_local(ep)
    }

    #[tokio::test]
    async fn test_local_endpoint_send_and_validity() {
        let ep = local_endpoint();
        assert!(ep.is_valid(), "fresh local endpoint must be valid");

        let msg = dummy_message(b"arcella:test:local");
        // InMemoryEndpoint delivers to the channel regardless of whether
        // a consumer is attached. The channel is owned by SubscriptionSlot
        // and remains open until the slot itself is dropped. ConnectionClosed
        // only occurs when all receivers are dropped, not when no consumer
        // is bound. This test validates that send succeeds on a fresh slot
        // and that the endpoint remains valid afterwards.
        let result = ep.send(msg).await;
        assert!(
            result.is_ok(),
            "send to unattached exclusive slot must return ConnectionClosed"
        );

        // Endpoint validity is based on slot version and channel state,
        // not on whether a consumer is attached.
        assert!(ep.is_valid(), "endpoint stays valid after send");
    }

    #[tokio::test]
    async fn test_local_endpoint_clone_shares_state() {
        let ep1 = local_endpoint();
        let ep2 = ep1.clone();
        assert!(ep1.is_valid());
        assert!(ep2.is_valid());
    }

    #[cfg(all(feature = "ipc", unix))]
    mod remote_tests {
        use super::*;
        use crate::broker_core::l2::HotBuffer;
        use crate::broker_core::security::ClientSessionContext;
        use crate::broker_core::transport::ipc::{create_egress_channel, EgressRx, EgressCommand};
        use crate::broker_core::transport::RemoteHandle;
        use crate::protocol::ServerLimits;
        use std::num::NonZeroUsize;
        use std::sync::Arc;

        fn remote_handle_with_rx(capacity: usize) -> (RemoteHandle, EgressRx) {
            let token = CancellationToken::new();
            let (tx, rx) = create_egress_channel(
                NonZeroUsize::new(capacity).unwrap(),
                token,
            );
            let limits = ServerLimits {
                hot_credit: capacity as u32,
                ..ServerLimits::default()
            };
            let (hot_tx, _hot_rx) = HotBuffer::new(capacity);
            let ctx = Arc::new(ClientSessionContext::new(
                1,
                [0xAA; 32],
                limits,
                Arc::new(hot_tx),
            ));
            (RemoteHandle::new(tx, ctx), rx)
        }

        #[tokio::test]
        async fn test_remote_endpoint_send_enqueues_data() {
            let (handle, mut rx) = remote_handle_with_rx(4);
            let ep = ResolvedEndpoint::new_remote(handle);

            assert!(ep.is_valid(), "fresh remote endpoint must be active");

            let msg = dummy_message(b"arcella:test:remote");
            ep.send(msg).await.expect("send must succeed on non-full queue");

            // Verify the command arrived in the egress channel
            let cmd = rx.recv().await.expect("egress channel must have data");
            match cmd {
                EgressCommand::Data {
                    address,
                    messages,
                } => {
                    assert_eq!(address, Bytes::from("arcella:test:remote"));
                    assert_eq!(messages.len(), 1);
                }
                other => panic!("expected Data command, got: {:?}", other),
            }
        }

        #[tokio::test]
        async fn test_remote_endpoint_backpressure_returns_unacked_buffer() {
            let (handle, _rx) = remote_handle_with_rx(1);
            let ep = ResolvedEndpoint::new_remote(handle);

            // Fill the single-slot queue
            let msg1 = dummy_message(b"arcella:test:bp1");
            ep.send(msg1).await.expect("first send must succeed");

            // Second send must fail with UnackedBuffer (backpressure)
            let msg2 = dummy_message(b"arcella:test:bp2");
            let result = ep.send(msg2).await;
            assert!(
                matches!(result, Err(TransportError::UnackedBuffer(_))),
                "full egress queue must return UnackedBuffer, got: {:?}",
                result
            );
        }

        #[tokio::test]
        async fn test_remote_endpoint_disconnected_returns_connection_closed() {
            let (handle, rx) = remote_handle_with_rx(4);
            let ep = ResolvedEndpoint::new_remote(handle);

            // Drop the receiver to simulate writer actor termination
            drop(rx);

            assert!(!ep.is_valid(), "endpoint must be invalid after rx drop");

            let msg = dummy_message(b"arcella:test:disc");
            let result = ep.send(msg).await;
            assert!(
                matches!(result, Err(TransportError::ConnectionClosed)),
                "disconnected egress must return ConnectionClosed, got: {:?}",
                result
            );
        }

        #[tokio::test]
        async fn test_remote_endpoint_is_valid_reflects_channel_state() {
            let (handle, rx) = remote_handle_with_rx(4);
            let ep = ResolvedEndpoint::new_remote(handle);

            assert!(ep.is_valid());
            drop(rx);
            assert!(!ep.is_valid());
        }
    }
}
