// arcella-broker/src/l2/credit_pool.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

use std::sync::atomic::{AtomicU32, Ordering};

/// Universal credit pool with an atomic counter.
///
/// Encapsulates the "consume / replenish / check availability" logic
/// for a single credit type (hot or cold). Used as a building
/// block inside `CreditManager`.
///
/// # Invariants
///
/// - `0 <= available <= limit` — the counter never goes out of bounds.
/// - `consume()` atomically decrements the counter, returning `false` at zero.
/// - `replenish()` atomically increments the counter, but not above `limit`.
///
/// # Thread Safety
///
/// All operations are lock-free (CAS loops on `AtomicU32`).
#[derive(Debug)]
pub struct CreditPool {
    available: AtomicU32,
    limit: AtomicU32,
}

impl CreditPool {
    /// Creates a pool with the initial value equal to the limit.
    #[inline]
    pub fn new(limit: u32) -> Self {
        Self {
            available: AtomicU32::new(limit),
            limit: AtomicU32::new(limit),
        }
    }

    /// Attempts to atomically consume one credit.
    ///
    /// Returns `true` if the credit was successfully consumed (`available > 0`).
    /// Returns `false` if there are no credits (client protocol violation).
    #[inline]
    pub fn consume(&self) -> bool {
        let mut current = self.available.load(Ordering::Acquire);
        loop {
            if current == 0 {
                return false;
            }
            match self.available.compare_exchange_weak(
                current,
                current - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    /// Replenishes one credit after sending an Ack / freeing a slot.
    ///
    /// The counter does not exceed `limit` (protection against duplicate Acks).
    pub fn replenish(&self) {
        let limit = self.limit();
        let mut current = self.available.load(Ordering::Acquire);
        loop {
            if current >= limit {
                return;
            }
            match self.available.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }

    /// Replenishes `count` credits atomically, capped at `limit`.
    ///
    /// Used after a cumulative Ack frees multiple slots in `UnackedBuffer`.
    /// A `count` of 0 is a no-op (defensive against zero-removed cumulative Acks).
    ///
    /// The counter never exceeds `limit` — protection against duplicate
    /// cumulative Acks or double-counting bugs.
    ///
    /// # Thread Safety
    ///
    /// Lock-free (CAS loop on `AtomicU32`).
    pub fn replenish_multiple(&self, count: u32) {
        if count == 0 {
            return;
        }
        let limit = self.limit();
        let mut current = self.available.load(Ordering::Acquire);
        loop {
            // Saturating addition to avoid overflow, then cap at limit.
            let target = current.saturating_add(count).min(limit);
            if target == current {
                // Already at limit (or count == 0, handled above).
                return;
            }
            match self.available.compare_exchange_weak(
                current,
                target,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }    

    /// Current number of available credits (for metrics and diagnostics).
    #[inline]
    pub fn available(&self) -> u32 {
        self.available.load(Ordering::Acquire)
    }

    /// Maximum credit limit.
    #[inline]
    pub fn limit(&self) -> u32 {
        self.limit.load(Ordering::Acquire)
    }

    /// Usage percentage (for metrics).
    #[inline]
    pub fn utilization_pct(&self) -> f64 {
        let limit = self.limit();
        let available= self.available();
        if limit == 0 {
            return 0.0;
        }
        let used = limit - available;
        (used as f64 / limit as f64) * 100.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_consume_and_replenish() {
        let pool = CreditPool::new(3);
        assert_eq!(pool.available(), 3);

        assert!(pool.consume());
        assert!(pool.consume());
        assert!(pool.consume());
        assert_eq!(pool.available(), 0);

        // The 4th consume does not succeed
        assert!(!pool.consume());

        pool.replenish();
        pool.replenish();
        assert_eq!(pool.available(), 2);
    }

    #[test]
    fn test_replenish_capped_at_limit() {
        let pool = CreditPool::new(2);
        assert!(pool.consume());

        for _ in 0..10 {
            pool.replenish();
        }
        assert_eq!(pool.available(), 2); // not above the limit
    }

    #[test]
    fn test_zero_limit() {
        let pool = CreditPool::new(0);
        assert!(!pool.consume());
        pool.replenish(); // must not panic
        assert_eq!(pool.available(), 0);
    }

    #[test]
    fn test_concurrent_consume_exact() {
        use std::sync::Arc;
        use std::thread;

        let pool = Arc::new(CreditPool::new(1000));
        let mut handles = vec![];

        for _ in 0..10 {
            let p = Arc::clone(&pool);
            handles.push(thread::spawn(move || {
                let mut consumed = 0u32;
                for _ in 0..200 {
                    if p.consume() {
                        consumed += 1;
                    }
                }
                consumed
            }));
        }

        let total: u32 = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(total, 1000);
        assert_eq!(pool.available(), 0);
    }

    #[test]
    fn test_replenish_multiple_basic() {
        let pool = CreditPool::new(10);
        for _ in 0..7 {
            assert!(pool.consume());
        }
        assert_eq!(pool.available(), 3);

        pool.replenish_multiple(5);
        assert_eq!(pool.available(), 8);
    }

    #[test]
    fn test_replenish_multiple_capped_at_limit() {
        let pool = CreditPool::new(10);
        for _ in 0..8 {
            assert!(pool.consume());
        }
        assert_eq!(pool.available(), 2);

        pool.replenish_multiple(100); // should cap at limit (10)
        assert_eq!(pool.available(), 10);
    }

    #[test]
    fn test_replenish_multiple_zero_is_noop() {
        let pool = CreditPool::new(5);
        assert!(pool.consume());
        assert_eq!(pool.available(), 4);

        pool.replenish_multiple(0);
        assert_eq!(pool.available(), 4);
    }

    #[test]
    fn test_replenish_multiple_at_limit_is_noop() {
        let pool = CreditPool::new(5);
        assert_eq!(pool.available(), 5);

        pool.replenish_multiple(10);
        assert_eq!(pool.available(), 5);
    }

    #[test]
    fn test_replenish_multiple_concurrent_exact() {
        use std::sync::Arc;
        use std::thread;

        let pool = Arc::new(CreditPool::new(1000));
        // Consume everything
        for _ in 0..1000 {
            assert!(pool.consume());
        }
        assert_eq!(pool.available(), 0);

        let handles: Vec<_> = (0..10)
            .map(|_| {
                let p = Arc::clone(&pool);
                thread::spawn(move || p.replenish_multiple(100))
            })
            .collect();

        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(pool.available(), 1000); // exactly limit, not more
    }    
}
