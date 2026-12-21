// arcella-broker/src/broker_core/l2/delivery_failure.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

//! Sender-side delivery failure notification (L2 §9.6.2).
//!
//! When the peer drops an outgoing Data frame, L2 MUST notify L3 of the
//! delivery failure **before** the UnackedBuffer slot is released. L2 pushes
//! the failure into [`DeliveryFailureSink`], L3 drains it. The buffering
//! belongs to L3 — the Frame reader must never wait (§13.5.2).
//!
//! # Why a concrete type and not a trait object
//!
//! §9.6.2 fixes the contract to a synchronous, non-blocking, infallible
//! enqueue and forbids any other behaviour: no error, no backpressure, no
//! await. Implementations therefore have nothing to vary — only the queue
//! differs, and that is data, not behaviour. A single concrete type keeps
//! the whole chain statically dispatched without threading a type parameter
//! through `SessionContextInner`, `SessionManager` and `BrokerServer`.
//!
//! # Contract
//!
//! - [`DeliveryFailureSink::on_delivery_failure`] accepts every call: it
//!   never fails and never blocks.
//! - It runs on the Frame reader task; an L3 that does not drain stalls the
//!   whole incoming direction once the queue is full.
//! - Duplicate Drops for an already-removed sequence never reach the sink:
//!   idempotence is enforced by L2 (§9.6), not here.
//! - Memory is bounded by `capacity`. Overflow evicts the oldest entry and
//!   is counted: losing a notification must be observable, never silent.

use bytes::Bytes;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::protocol::Frame;

use super::{CreditPool, DropCooldownTracker, UnackedBuffer};

/// Drop reason codes (L2 §7.5). Exactly three codes are defined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DropReason {
    TtlExpired = 0,
    BufferOverflow = 1,
    AddressRemoved = 2,
}

impl DropReason {
    /// Maps a wire code. `None` for unknown codes: a protocol violation,
    /// the caller decides the reaction (teardown per §7.5).
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::TtlExpired),
            1 => Some(Self::BufferOverflow),
            2 => Some(Self::AddressRemoved),
            _ => None,
        }
    }
}

/// A delivery failure reported to L3 (§9.6.2a).
///
/// Carries the original frame so L3 can correlate by `message_id` and
/// decide whether to re-publish, compensate, or log. L2 does not interpret
/// the payload.
#[derive(Debug, Clone)]
pub struct DeliveryFailure {
    pub session_sequence: u64,
    pub address: Bytes,
    pub reason: DropReason,
    pub frame: Frame,
}

/// L3-owned queue of outgoing delivery failures (L2 §9.6.2).
///
/// L2 is the single producer (the Frame reader task of this direction),
/// L3 is the consumer. The critical section is a short `parking_lot` lock
/// with no `await` inside; the reader never awaits here.
#[derive(Debug)]
pub struct DeliveryFailureSink {
    queue: Mutex<VecDeque<DeliveryFailure>>,
    capacity: usize,
    evicted: AtomicU64,
}

impl DeliveryFailureSink {
    /// Creates a sink bounded to `capacity` entries.
    ///
    /// `capacity` is `hot_credit`: a full window's worth of failures is the
    /// burst L3 must be able to absorb before it drains. The storage is
    /// reserved up front, so the notification path never reallocates.
    ///
    /// # Panics
    /// Panics if `capacity` is 0.
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "delivery failure sink capacity must be > 0");
        Self {
            queue: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
            evicted: AtomicU64::new(0),
        }
    }

    /// Enqueues a failure. Never blocks, never fails (§9.6.2).
    ///
    /// Called by the Frame reader strictly BEFORE the UnackedBuffer slot is
    /// released. On overflow the oldest entry is evicted: an L3 that does
    /// not drain is a bug, and the loss is counted rather than hidden.
    pub fn on_delivery_failure(&self, failure: DeliveryFailure) {
        // Emitted before taking the lock: a tracing subscriber may perform
        // blocking I/O, which must not run under the queue lock.
        tracing::warn!(
            session_sequence = failure.session_sequence,
            address = %String::from_utf8_lossy(&failure.address),
            reason = failure.reason as u8,
            "Outgoing frame dropped by peer"
        );

        let overflow = {
            let mut q = self.queue.lock();
            let overflow = q.len() == self.capacity;
            if overflow {
                q.pop_front();
            }
            q.push_back(failure);
            overflow
        };

        if overflow {
            let total = self.evicted.fetch_add(1, Ordering::Relaxed) + 1;
            tracing::error!(
                evicted_total = total,
                capacity = self.capacity,
                "Delivery failure queue overflow: L3 is not draining (§9.6.2)"
            );
        }
    }

    /// Resolves an incoming Drop for an outgoing frame (L2 §9.6.2).
    ///
    /// Single implementation of the normative ordering, shared by the
    /// endpoint convenience API and the Frame reader:
    ///
    /// 1. **Non-destructive lookup.** Absent => duplicate/unknown sequence:
    ///    idempotent no-op.
    /// 2. **Notify L3** through this sink — strictly BEFORE the slot is
    ///    released. L3 owns the buffering of failures (§13.5.2).
    /// 3. **Release the slot** and return one outgoing credit (window freed).
    /// 4. **Start `drop_cooldown`** for the destination address.
    ///
    /// Releasing the slot without notifying L3 is forbidden (§9.6.2).
    ///
    /// # Concurrency
    ///
    /// The reader task is the sole outcome handler of its direction and the
    /// writer only ever appends, so no concurrent remover can race the
    /// lookup-then-remove pair.
    ///
    /// # Returns
    ///
    /// `true` for a primary Drop (slot present and released), `false` for a
    /// duplicate/unknown sequence.
    pub fn resolve_drop(
        &self,
        sequence: u64,
        reason: DropReason,
        unacked: &UnackedBuffer,
        credits: &CreditPool,
        cooldown: &DropCooldownTracker,
    ) -> bool {
        // 1. Non-destructive lookup; absent => duplicate Drop, no-op (§9.6).
        let entry = match unacked.get_entry(sequence) {
            Some(e) => e,
            None => return false,
        };

        // 2. Notify L3 BEFORE the slot is released (§9.6.2a).
        self.on_delivery_failure(DeliveryFailure {
            session_sequence: sequence,
            address: entry.address.clone(),
            reason,
            frame: entry.frame,
        });

        // 3. Release the slot and the window (§9.6.2b).
        let removed = unacked.remove(sequence);
        debug_assert!(removed, "entry vanished between lookup and remove");
        if removed {
            credits.replenish();
        }

        // 4. Cooldown for the address (§9.6.2c).
        cooldown.start(entry.address);

        removed
    }

    /// L3 drain point. Non-blocking; `None` when no failure is pending.
    pub fn try_recv(&self) -> Option<DeliveryFailure> {
        self.queue.lock().pop_front()
    }

    /// Number of failures awaiting drain.
    #[inline]
    pub fn len(&self) -> usize {
        self.queue.lock().len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Maximum number of retained failures. Immutable, therefore lock-free.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Notifications lost to overflow. Expected to stay 0.
    #[inline]
    pub fn evicted(&self) -> u64 {
        self.evicted.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure(sequence: u64) -> DeliveryFailure {
        DeliveryFailure {
            session_sequence: sequence,
            address: Bytes::from("a:b"),
            reason: DropReason::BufferOverflow,
            frame: Frame::data(Bytes::from("x")),
        }
    }

    #[test]
    fn drop_reason_wire_codes() {
        assert_eq!(DropReason::from_u8(0), Some(DropReason::TtlExpired));
        assert_eq!(DropReason::from_u8(1), Some(DropReason::BufferOverflow));
        assert_eq!(DropReason::from_u8(2), Some(DropReason::AddressRemoved));
        assert_eq!(DropReason::from_u8(3), None);
        assert_eq!(DropReason::from_u8(255), None);
    }


    /// L3 correlates by `message_id`, so the entry must survive verbatim
    /// and the drain order must be FIFO.
    #[test]
    fn drain_is_fifo_and_preserves_the_entry() {
        let sink = DeliveryFailureSink::new(4);
        assert!(sink.is_empty());

        sink.on_delivery_failure(failure(1));
        sink.on_delivery_failure(failure(2));
        assert_eq!(sink.len(), 2);

        let first = sink.try_recv().unwrap();
        assert_eq!(first.session_sequence, 1);
        assert_eq!(first.address, Bytes::from("a:b"));
        assert_eq!(first.reason, DropReason::BufferOverflow);
        assert_eq!(first.frame.frame_type, crate::protocol::FrameType::Data as u8);

        assert_eq!(sink.try_recv().unwrap().session_sequence, 2);
        assert!(sink.try_recv().is_none());
        assert!(sink.is_empty());
        assert_eq!(sink.evicted(), 0);
    }

    /// Overflow is legal only as an observable L3 defect: the newest
    /// notifications are kept, the loss is counted.
    #[test]
    fn overflow_evicts_oldest_and_counts() {
        let sink = DeliveryFailureSink::new(2);

        sink.on_delivery_failure(failure(1));
        sink.on_delivery_failure(failure(2));
        sink.on_delivery_failure(failure(3));

        assert_eq!(sink.len(), 2);
        assert_eq!(sink.capacity(), 2);
        assert_eq!(sink.evicted(), 1);
        assert_eq!(sink.try_recv().unwrap().session_sequence, 2);
        assert_eq!(sink.try_recv().unwrap().session_sequence, 3);
    }

    /// The sink lives in the session context, shared across tasks.
    #[test]
    fn sink_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<DeliveryFailureSink>();
    }

    #[test]
    #[should_panic(expected = "capacity must be > 0")]
    fn zero_capacity_is_rejected() {
        let _ = DeliveryFailureSink::new(0);
    }

    /// §9.6.2: L3 must receive the original frame, and only then is the
    /// window freed. A remove-first implementation would leave the sink empty.
    #[test]
    fn resolve_drop_notifies_l3_then_frees_the_window() {
        let unacked = UnackedBuffer::new(2);
        let credits = CreditPool::new(2);
        let sink = DeliveryFailureSink::new(2);
        let cooldown = DropCooldownTracker::new(100);
        let address = Bytes::from("a:b");

        assert!(credits.consume());
        unacked
            .push(1, Frame::data(Bytes::from("x")), address.clone())
            .unwrap();

        assert!(sink.resolve_drop(
            1,
            DropReason::BufferOverflow,
            &unacked,
            &credits,
            &cooldown,
        ));

        let f = sink.try_recv().unwrap();
        assert_eq!(f.session_sequence, 1);
        assert_eq!(f.address, address);
        assert_eq!(f.reason, DropReason::BufferOverflow);
        assert_eq!(f.frame.frame_type, crate::protocol::FrameType::Data as u8);

        assert!(unacked.is_empty());
        assert_eq!(credits.available(), 2);
        assert!(cooldown.is_blocked(&address));
        assert_eq!(sink.evicted(), 0);
    }

    /// A repeated Drop for an already-removed sequence is a no-op: no second
    /// notification, no second credit (§9.6).
    #[test]
    fn duplicate_drop_is_a_noop() {
        let unacked = UnackedBuffer::new(2);
        let credits = CreditPool::new(2);
        let sink = DeliveryFailureSink::new(2);
        let cooldown = DropCooldownTracker::new(0);

        assert!(credits.consume());
        unacked
            .push(1, Frame::data(Bytes::from("x")), Bytes::from("a:b"))
            .unwrap();

        assert!(sink.resolve_drop(1, DropReason::TtlExpired, &unacked, &credits, &cooldown));
        assert!(sink.try_recv().is_some());

        assert!(!sink.resolve_drop(1, DropReason::TtlExpired, &unacked, &credits, &cooldown));
        assert!(sink.is_empty());
        assert_eq!(credits.available(), 2);
    }

    #[test]
    fn unknown_sequence_is_a_noop() {
        let unacked = UnackedBuffer::new(2);
        let credits = CreditPool::new(2);
        let sink = DeliveryFailureSink::new(2);
        let cooldown = DropCooldownTracker::new(100);

        assert!(!sink.resolve_drop(42, DropReason::AddressRemoved, &unacked, &credits, &cooldown));
        assert!(sink.is_empty());
        assert_eq!(credits.available(), 2);
        assert!(cooldown.is_empty());
    }    
}
