// arcella-broker/src/broker_core/l2/drop_cooldown.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

//! Per-address drop cooldown (L2 §4.7, §7.5, §9.6.2c).
//!
//! After a Drop is received for an address, sending to that address is
//! forbidden for `drop_cooldown_ms`. This tracker records the deadline and
//! exposes the state; enforcement at the send gate is wired in Stage 10.
//!
//! Memory: at most one entry per distinct dropped address; expired entries
//! are evicted lazily on lookup. `parking_lot::Mutex` guards a short
//! critical section; the reader never awaits here.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::Mutex;

#[derive(Debug)]
pub struct DropCooldownTracker {
    cooldown_ms: u32,
    deadlines: Mutex<HashMap<Bytes, Instant>>,
}

impl DropCooldownTracker {
    /// `cooldown_ms` comes from `ServerLimits.drop_cooldown_ms`.
    /// Zero disables the mechanism entirely.
    pub fn new(cooldown_ms: u32) -> Self {
        Self {
            cooldown_ms,
            deadlines: Mutex::new(HashMap::new()),
        }
    }

    /// Starts (or restarts) the cooldown for `address` (§9.6.2c).
    pub fn start(&self, address: Bytes) {
        if self.cooldown_ms == 0 {
            return;
        }
        let deadline = Instant::now() + Duration::from_millis(self.cooldown_ms as u64);
        self.deadlines.lock().insert(address, deadline);
    }

    /// `true` while sending to `address` is forbidden.
    /// Expired entries are removed lazily.
    pub fn is_blocked(&self, address: &Bytes) -> bool {
        let mut guard = self.deadlines.lock();
        match guard.get(address) {
            Some(&deadline) if Instant::now() < deadline => true,
            Some(_) => {
                guard.remove(address);
                false
            }
            None => false,
        }
    }

    /// Number of tracked entries (metrics; may include not-yet-evicted
    /// expired ones).
    pub fn len(&self) -> usize {
        self.deadlines.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_blocks_then_expires() {
        let t = DropCooldownTracker::new(10);
        let a = Bytes::from("a:b");
        assert!(!t.is_blocked(&a));
        t.start(a.clone());
        assert!(t.is_blocked(&a));
        std::thread::sleep(Duration::from_millis(20));
        assert!(!t.is_blocked(&a));
        // Lazy eviction removed the entry.
        assert!(t.is_empty());
    }

    #[test]
    fn zero_duration_disables_cooldown() {
        let t = DropCooldownTracker::new(0);
        let a = Bytes::from("a:b");
        t.start(a.clone());
        assert!(!t.is_blocked(&a));
        assert!(t.is_empty());
    }

    #[test]
    fn restart_extends_deadline_and_is_per_address() {
        let t = DropCooldownTracker::new(50);
        let a = Bytes::from("a");
        let b = Bytes::from("b");
        t.start(a.clone());
        std::thread::sleep(Duration::from_millis(30));
        t.start(a.clone()); // restart before expiry
        std::thread::sleep(Duration::from_millis(30));
        assert!(t.is_blocked(&a));  // 60ms elapsed, but deadline was restarted
        assert!(!t.is_blocked(&b)); // address isolation
    }
}
