// arcella-broker/src/broker_core/l2/credit_manager.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::protocol::ServerLimits;
use super::CreditPool;

/// Server-side credit manager for a single client session.
///
/// Tracks the "shadow" credit counters that the server maintains to detect
/// protocol violations by the client, together with the authoritative
/// `total_returned` counters published to the peer via `CreditGrant`
/// snapshots (L2 §7.3, §8.4.6).
///
/// # Components
///
/// * `hot` / `cold` — the available-credit shadow counters. They decrease
///   when an incoming `Data` frame is accepted and increase when the frame
///   reaches a terminal outcome (`Ack`/`Drop`).
/// * `total_returned_hot` / `total_returned_cold` — **authoritative**
///   cumulative counters of credits returned to the peer for the whole
///   session. They are incremented at the moment of the primary outcome
///   (§9.2–9.5), never at snapshot publication time, and never decrease.
///
/// # Conservativeness bounds (§7.3, §8.4.6)
///
/// * `total_returned(hot)` ≤ number of frames with a primary `Ack`/`Drop`
/// * `total_returned(cold)` ≤ number of released cold-pool cells (Stage 10)
///
/// # Thread Safety
///
/// All operations are **lock-free** using atomic CAS loops (in `CreditPool`)
/// and atomic increments, allowing concurrent frame processing from multiple
/// tasks.
#[derive(Debug)]
pub struct CreditManager {
    /// Available hot credits (shadow counter).
    hot: CreditPool,

    /// Available cold credits (for backpressure buffer cells).
    /// Reserved for Stage 10 (full two-tier credit system).
    cold: CreditPool,

    /// Authoritative cumulative count of hot credits returned to the peer
    /// for the whole session (unit: Data frame, §7.3). Monotonic.
    total_returned_hot: AtomicU64,

    /// Authoritative cumulative count of cold pool cells returned to the
    /// peer for the whole session (unit: cell, §7.3). Monotonic.
    /// Always 0 until the cold path lands in Stage 10.
    total_returned_cold: AtomicU64,

    /// Last applied incoming hot `CreditGrant` total (§7.3 max-based rule).
    applied_returned_hot: AtomicU64,

    /// Last applied incoming cold `CreditGrant` total (Stage 10).
    applied_returned_cold: AtomicU64,
}

impl CreditManager {
    /// Creates a new credit manager with full credit allocation from ServerLimits.
    ///
    /// Called immediately after successful handshake. The initial values equal
    /// the credits granted to the client; `total_returned` starts at zero.
    pub fn new(limits: &ServerLimits) -> Self {
        Self {
            hot: CreditPool::new(limits.hot_credit),
            cold: CreditPool::new(limits.cold_credit),
            total_returned_hot: AtomicU64::new(0),
            total_returned_cold: AtomicU64::new(0),
            applied_returned_hot: AtomicU64::new(0),
            applied_returned_cold: AtomicU64::new(0),
        }
    }

    // ── Pool access ──────────────────────────────────────────────

    /// The hot credit shadow pool (available-credit counter).
    #[inline]
    pub fn hot(&self) -> &CreditPool {
        &self.hot
    }

    /// The cold credit shadow pool (available-credit counter).
    #[inline]
    pub fn cold(&self) -> &CreditPool {
        &self.cold
    }

    // ── total_returned (§8.4.6) ─────────────────────────────────

    /// Records one hot credit returned to the peer.
    ///
    /// MUST be called at the moment of the primary outcome — when the
    /// Ingress dispatcher resolves a frame to `Ack` or `Drop` (§9.2–9.5) —
    /// and never at snapshot publication time.
    #[inline]
    pub fn record_hot_return(&self) {
        self.total_returned_hot.fetch_add(1, Ordering::Relaxed);
    }

    /// Records one cold pool cell returned to the peer (Stage 10).
    #[inline]
    pub fn record_cold_return(&self) {
        self.total_returned_cold.fetch_add(1, Ordering::Relaxed);
    }

    /// Authoritative cumulative hot credits returned so far.
    /// Used by the writer to publish idempotent `CreditGrant` snapshots.
    #[inline]
    pub fn total_returned_hot(&self) -> u64 {
        self.total_returned_hot.load(Ordering::Relaxed)
    }

    /// Authoritative cumulative cold cells returned so far (Stage 10).
    #[inline]
    pub fn total_returned_cold(&self) -> u64 {
        self.total_returned_cold.load(Ordering::Relaxed)
    }

   // ── CreditGrant application (§7.3, §8.4.6) ───────────────

    /// Applies an incoming `CreditGrant` from the peer.
    ///
    /// Returns `Ok(())` when the grant is accepted (including when it is
    /// stale/duplicate and simply ignored). Returns `Err(reason)` when the
    /// grant violates the conservativeness bounds (§7.3 invariants):
    ///
    /// * `total_returned > last_sent_sequence` — the peer claims to have
    ///   returned more credits than we ever assigned; a protocol violation.
    ///
    /// * `total_returned < applied_returned` — out-of-order snapshot;
    ///   ignored without touching `applied_returned` (the max-based rule).
    ///
    /// The sender's outgoing window is NOT affected — it is determined by
    /// `hot_credit − UnackedBuffer.len()` (§8.1.1, §8.4.3), not by grants.
    pub fn apply_credit_grant(
        &self,
        credit_type: u8,
        total_returned: u64,
        last_sent_sequence: u64,
    ) -> Result<(), &'static str> {
        use std::sync::atomic::Ordering;

        // Conservativeness bound (§7.3): the peer cannot have returned more
        // than we ever assigned.
        if total_returned > last_sent_sequence {
            return Err("total_returned exceeds last_sent_sequence");
        }

        match credit_type {
            crate::protocol::payloads::CreditGrantPayload::CREDIT_TYPE_HOT => {
                let applied = self.applied_returned_hot.load(Ordering::Relaxed);
                if total_returned < applied {
                    // Stale / out-of-order snapshot — ignore silently.
                    return Ok(());
                }
                // max-based application: idempotent under reorder/duplicate.
                self.applied_returned_hot.fetch_max(total_returned, Ordering::Relaxed);
                Ok(())
            }
            crate::protocol::payloads::CreditGrantPayload::CREDIT_TYPE_COLD => {
                let applied = self.applied_returned_cold.load(Ordering::Relaxed);
                if total_returned < applied {
                    return Ok(());
                }
                self.applied_returned_cold.fetch_max(total_returned, Ordering::Relaxed);
                Ok(())
            }
            _ => Err("unknown credit_type"),
        }
    }

    /// Last applied hot `CreditGrant` total (diagnostics / reconciliation).
    #[inline]
    pub fn applied_returned_hot(&self) -> u64 {
        self.applied_returned_hot.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Last applied cold `CreditGrant` total (Stage 10).
    #[inline]
    pub fn applied_returned_cold(&self) -> u64 {
        self.applied_returned_cold.load(std::sync::atomic::Ordering::Relaxed)
    }    
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_limits(hot: u32, cold: u32) -> ServerLimits {
        ServerLimits {
            hot_credit: hot,
            cold_credit: cold,
            ..ServerLimits::default()
        }
    }

    #[test]
    fn test_consume_and_replenish() {
        let limits = make_limits(3, 1);
        let mgr = CreditManager::new(&limits);

        assert_eq!(mgr.hot().available(), 3);

        // Consume all 3 credits
        assert!(mgr.hot().consume());
        assert!(mgr.hot().consume());
        assert!(mgr.hot().consume());
        assert_eq!(mgr.hot().available(), 0);

        // 4th consume fails (protocol violation)
        assert!(!mgr.hot().consume());

        // Replenish 2 credits
        mgr.hot().replenish();
        mgr.hot().replenish();
        assert_eq!(mgr.hot().available(), 2);

        // Can consume 2 more
        assert!(mgr.hot().consume());
        assert!(mgr.hot().consume());
        assert_eq!(mgr.hot().available(), 0);
    }

    #[test]
    fn test_replenish_capped_at_limit() {
        let limits = make_limits(2, 1);
        let mgr = CreditManager::new(&limits);

        // Consume 1
        assert!(mgr.hot().consume());
        assert_eq!(mgr.hot().available(), 1);

        // Replenish 5 times (but capped at limit=2)
        for _ in 0..5 {
            mgr.hot().replenish();
        }
        assert_eq!(mgr.hot().available(), 2); // Capped at limit
    }

    #[test]
    fn test_total_returned_starts_at_zero() {
        let limits = make_limits(4, 2);
        let mgr = CreditManager::new(&limits);

        assert_eq!(mgr.total_returned_hot(), 0);
        assert_eq!(mgr.total_returned_cold(), 0);
    }

    /// `total_returned` is independent of the shadow pool: a frame that is
    /// dropped on arrival (no staging) still counts as returned to the peer,
    /// while the shadow pool merely reflects availability (§8.4.6).
    #[test]
    fn test_total_returned_is_independent_of_pool() {
        let limits = make_limits(2, 1);
        let mgr = CreditManager::new(&limits);

        mgr.record_hot_return();
        mgr.record_hot_return();
        mgr.record_hot_return();

        assert_eq!(mgr.total_returned_hot(), 3);
        // The shadow pool is untouched by `record_*`.
        assert_eq!(mgr.hot().available(), 2);

        mgr.record_cold_return();
        assert_eq!(mgr.total_returned_cold(), 1);
        assert_eq!(mgr.cold().available(), 1);
    }

    #[test]
    fn test_concurrent_consume() {
        use std::sync::Arc;
        use std::thread;

        let limits = make_limits(1000, 10);
        let mgr = Arc::new(CreditManager::new(&limits));
        let mut handles = vec![];

        // Spawn 10 threads, each trying to consume 200 credits
        for _ in 0..10 {
			
            let mgr = Arc::clone(&mgr);
            handles.push(thread::spawn(move || {
                let mut consumed = 0;
                for _ in 0..200 {
                    if mgr.hot().consume() {
                        consumed += 1;
                    }
                }
                consumed
            }));
        }

        let total_consumed: u32 = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .sum();

        // Total consumed must be exactly 1000 (the limit)
        assert_eq!(total_consumed, 1000);
        assert_eq!(mgr.hot().available(), 0);
    }

    #[test]
    fn test_concurrent_record_hot_return() {
        use std::sync::Arc;
        use std::thread;

        let limits = make_limits(4, 0);
        let mgr = Arc::new(CreditManager::new(&limits));
        let mut handles = vec![];

        for _ in 0..8 {
            let mgr = Arc::clone(&mgr);
            handles.push(thread::spawn(move || {
                for _ in 0..1000 {
                    mgr.record_hot_return();
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(mgr.total_returned_hot(), 8000);
    }
}
