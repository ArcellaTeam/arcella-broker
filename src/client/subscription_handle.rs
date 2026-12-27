// arcella-broker/src/client/subscription_handle.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

//! RAII guard for a client consumer binding.
//!
//! Extracted from `client/mod.rs` so the facade module stays focused on
//! `BrokerClient`. The guard pairs the binding-scoped cancellation token
//! with the address claim and releases both together on drop.

use std::sync::Arc;
use tokio_util::sync::CancellationToken;

use crate::broker_core::{
    registry::RouteTarget,
    subscription::SubscriptionHandle,
};

/// RAII guard for a client consumer binding.
///
/// Owns two things that must be released together:
/// - the `SubscriptionHandle` (binding-scoped cancellation token);
/// - the claim taken by [`RouteTarget::try_attach`] on the address.
///
/// Dropping this guard detaches the consumer AND releases the claim: the
/// Exclusive attach flag is cleared, or the LoadBalanced consumer counter is
/// decremented. The address itself, its queue and buffered messages are never
/// touched — address lifecycle belongs to the control plane.
///
/// Without this pairing the claim would leak: an Exclusive address would stay
/// permanently occupied, and a LoadBalanced group would never observe emptiness.
#[must_use = "dropping the handle immediately detaches the consumer"]
pub struct ClientSubscriptionHandle {
    handle: SubscriptionHandle,
    target: Arc<RouteTarget>,
}

impl ClientSubscriptionHandle {
    // Visible to the parent `client` module only: the guard is constructed
    // exclusively by `BrokerClient::subscribe`, which pairs a successful
    // `try_attach` claim with exactly one guard.
    pub(super) fn new(handle: SubscriptionHandle, target: Arc<RouteTarget>) -> Self {
        Self { handle, target }
    }

    /// Returns the logical address this binding is attached to.
    #[inline]
    pub fn address(&self) -> &str {
        self.handle.address()
    }

    /// Returns a reference to the binding-scoped cancellation token.
    #[inline]
    pub fn cancel_token(&self) -> &CancellationToken {
        self.handle.cancel_token()
    }

    /// Whether this binding has been detached.
    #[inline]
    pub fn is_detached(&self) -> bool {
        self.handle.is_detached()
    }
}

impl Drop for ClientSubscriptionHandle {
    fn drop(&mut self) {
        // Stop the consumer FIRST, then release the claim. The reverse order
        // would let a new Exclusive consumer attach while this one is still
        // reading from the same queue.
        self.handle.cancel_token().cancel();
        self.target.detach();
        // `handle` drops next; its own cancel is idempotent.
    }
}
