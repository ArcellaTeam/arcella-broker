// arcella-broker/src/broker_core/l2/outcome_journal.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

//! Outcome Journal — bounded FIFO of frame outcomes.
//!
//! # Purpose (L2 §13.4.7)
//!
//! Stores the outcome (Delivered/Dropped) of each processed Data frame to enable
//! idempotent duplicate handling. When a duplicate frame arrives:
//! - If the journal shows "delivered" → send duplicate Ack
//! - If the journal shows "dropped" → send duplicate Drop with original reason
//! - If no evidence → ignore (no Ack sent)
//!
//! # Architecture
//!
//! Bounded FIFO of depth `hot_credit`, ordered by **publication time**, not by
//! sequence number. Each entry stores the full `session_sequence`; lookup is a
//! linear scan with an exact match, so an evicted slot yields "no evidence"
//! rather than a foreign outcome. Publication ordering is what makes the
//! deferred cold-path write (§10.2) safe: a late entry is appended, never
//! overwriting a live one.
//!
//! # Thread Safety
//!
//! Shared between the Frame reader, which classifies duplicates (§13.4.4), and
//! the Ingress dispatcher, which is the sole writer (§10.2). Access goes through
//! a synchronous mutex; no `await` may be held under the lock.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};

/// Terminal outcome of a processed Data frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameOutcome {
    /// Frame was successfully delivered to L3.
    Delivered,
    /// Frame was dropped with the given reason code.
    /// Reason codes: 0 = ttl_expired, 1 = buffer_overflow, 2 = address_removed
    Dropped { reason: u8 },
}

/// Entry in the outcome journal.
#[derive(Debug, Clone, Copy)]
struct JournalEntry {
    sequence: u64,
    outcome: FrameOutcome,
}

/// Bounded FIFO of frame outcomes, ordered by publication time.
///
/// # Invariants
///
/// - Capacity equals `hot_credit` (bounded memory).
/// - Entries are appended in publication order; sequence numbers may arrive out
///   of order (deferred cold-path write, §10.2).
/// - Eviction removes the oldest *published* entry, never a slot chosen by
///   sequence arithmetic.
/// - `record` is called exactly once per sequence. A duplicate Data frame replays
///   the stored outcome (§13.4.5) and MUST NOT record again: a second entry would
///   waste window capacity and evict live evidence sooner. `record` is idempotent,
///   so a stray replay is a no-op rather than a corruption.
/// - Lookup returns the outcome if present, or `None` ("no evidence").
///
/// # Cold custody
///
/// A frame handed to a cold cell advances `last_resolved` immediately, while its
/// journal entry is deferred until the final Ack/Drop (§10.2). Absence of an entry
/// for `seq <= last_resolved` is therefore *expected* during custody: the
/// classifier must test cold custody before consulting the journal (§13.4.4).
///
/// # Capacity sufficiency
///
/// Evidence is needed only while a frame is still unacked at the peer. Such frames
/// occupy the peer's window, so at most `hot_credit` of them exist at any instant,
/// each contributing at most one entry. Entries for acknowledged frames are dead
/// weight and are evicted first: publication order matches the order in which
/// Ack/Drop leave the reliable control lane (FIFO, §13.5.4). Evicting a live entry
/// would require `hot_credit` newer publications, which requires the peer to free
/// that many slots — i.e. to receive this frame's own Ack first. Lane overflow is
/// fatal, so an Ack cannot be silently lost.
///
/// The simpler range argument (`[last_resolved - hot_credit + 1, last_resolved]`)
/// is valid only without the cold path: deferred writes append out of sequence
/// order and must not be reasoned about as a range.
pub struct OutcomeJournal {
    entries: VecDeque<JournalEntry>,
    capacity: usize,
    misses: u64,
}

impl OutcomeJournal {
    /// Creates a new journal with the specified capacity.
    ///
    /// # Arguments
    ///
    /// * `capacity` — Maximum number of entries to retain (typically `hot_credit`).
    ///
    /// # Panics
    ///
    /// Panics if `capacity` is 0.
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "OutcomeJournal capacity must be > 0");
        Self {
            entries: VecDeque::with_capacity(capacity),
            capacity,
            misses: 0,
        }
    }

    /// Records the outcome of a processed frame.
    ///
    /// If the journal is full, the oldest entry is evicted (FIFO).
    ///
    /// # Contract
    ///
    /// Exactly once per `sequence`, by the Ingress dispatcher. Repeated Ack/Drop
    /// for a duplicate replay the stored outcome and must not call this again
    /// (§13.4.5); `total_returned` is likewise incremented only on the primary
    /// outcome (§8.4.6).
    ///
    /// # Arguments
    ///
    /// * `sequence` — The `session_sequence` of the processed frame.
    /// * `outcome` — The terminal outcome (Delivered or Dropped).
    pub fn record(&mut self, sequence: u64, outcome: FrameOutcome) {
        // Exactly one entry per sequence (§13.4.5, §8.4.6). A replayed Ack/Drop
        // must not publish again: a duplicate entry consumes window capacity and
        // evicts live evidence sooner. `peek` returns the first match, so the
        // primary outcome always wins — enforce that in release as well.
        if let Some(existing) = self.peek(sequence) {
            debug_assert_eq!(
                existing, outcome,
                "outcome journal: conflicting re-publication for sequence {sequence}"
            );
            return;
        }
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(JournalEntry { sequence, outcome });
    }

    /// Classifier entry point (§13.4.4): looks up the outcome, counting a miss.
    ///
    /// A miss is the "no evidence" branch — the duplicate is ignored and no Ack
    /// is emitted — and is exported as `outcome_journal_misses` (§15.3).
    ///
    /// # Precondition
    ///
    /// Called only after the `staging` and `cold custody` branches of §13.4.4
    /// have been excluded. Counting a staging hit here would inflate the metric
    /// and mask real evidence loss.
    ///
    /// # Telemetry
    ///
    /// Only the counter is updated here. The `tracing` event for a miss belongs
    /// to the caller and must be emitted after the guard is dropped: a subscriber
    /// may perform blocking I/O, which must not run under the journal lock.
    ///
    /// # Returns
    ///
    /// - `Some(outcome)` if the sequence is found in the journal.
    /// - `None` if the sequence is not present (evicted or never recorded).
    pub fn lookup(&mut self, sequence: u64) -> Option<FrameOutcome> {
        let found = self.peek(sequence);
        if found.is_none() {
            self.misses += 1;
        }
        found
    }

    /// Pure read that does not touch the miss counter.
    ///
    /// Used by diagnostics (`IngressDispatcher::lookup_outcome`), which must not
    /// pollute a metric defined over duplicate classification.
    pub fn peek(&self, sequence: u64) -> Option<FrameOutcome> {
        // Linear scan over at most `hot_credit` entries. Entries are ordered by
        // publication time, NOT by sequence: the deferred cold-path write (§10.2)
        // appends out of order, so binary search over `sequence` is invalid.
        self.entries
            .iter()
            .find(|entry| entry.sequence == sequence)
            .map(|entry| entry.outcome)
    }

    /// Returns the number of entries currently in the journal.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true if the journal is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the capacity of the journal.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Number of lookups that found no evidence (§15.3 `outcome_journal_misses`).
    #[inline]
    pub fn misses(&self) -> u64 {
        self.misses
    }    
}

/// Journal shared between the Frame reader (classifier) and the Ingress
/// dispatcher (sole writer).
pub type SharedOutcomeJournal = Arc<Mutex<OutcomeJournal>>;

/// Creates a journal sized to the credit window, ready to be shared.
pub fn shared_outcome_journal(capacity: usize) -> SharedOutcomeJournal {
    Arc::new(Mutex::new(OutcomeJournal::new(capacity)))
}

/// Locks a shared journal, recovering from poisoning.
///
/// A panic inside `record` can at worst leave one entry fewer, which is a legal
/// state ("no evidence"). Recovering is preferable to killing the task.
///
/// The critical section must not contain an `await`. `lookup` needs mutable
/// access, so a stored guard must be bound as `mut`; a temporary guard works
/// as-is.
#[inline]
pub fn lock_journal(j: &SharedOutcomeJournal) -> MutexGuard<'_, OutcomeJournal> {
    j.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_record_and_lookup() {
        let mut journal = OutcomeJournal::new(3);

        journal.record(1, FrameOutcome::Delivered);
        journal.record(2, FrameOutcome::Dropped { reason: 1 });
        journal.record(3, FrameOutcome::Delivered);

        assert_eq!(journal.lookup(1), Some(FrameOutcome::Delivered));
        assert_eq!(journal.lookup(2), Some(FrameOutcome::Dropped { reason: 1 }));
        assert_eq!(journal.lookup(3), Some(FrameOutcome::Delivered));
        assert_eq!(journal.lookup(4), None);
    }

    #[test]
    fn test_eviction() {
        let mut journal = OutcomeJournal::new(2);

        journal.record(1, FrameOutcome::Delivered);
        journal.record(2, FrameOutcome::Delivered);
        journal.record(3, FrameOutcome::Delivered); // Evicts sequence 1

        assert_eq!(journal.lookup(1), None); // Evicted
        assert_eq!(journal.lookup(2), Some(FrameOutcome::Delivered));
        assert_eq!(journal.lookup(3), Some(FrameOutcome::Delivered));
    }

    #[test]
    fn test_drop_reasons_preserved() {
        let mut journal = OutcomeJournal::new(5);

        journal.record(10, FrameOutcome::Dropped { reason: 0 }); // ttl_expired
        journal.record(11, FrameOutcome::Dropped { reason: 1 }); // buffer_overflow
        journal.record(12, FrameOutcome::Dropped { reason: 2 }); // address_removed

        assert_eq!(journal.lookup(10), Some(FrameOutcome::Dropped { reason: 0 }));
        assert_eq!(journal.lookup(11), Some(FrameOutcome::Dropped { reason: 1 }));
        assert_eq!(journal.lookup(12), Some(FrameOutcome::Dropped { reason: 2 }));
    }

    /// The property that distinguishes this structure from a positional ring:
    /// a deferred cold-path outcome is appended and keeps the newer entries.
    #[test]
    fn late_publication_is_appended_and_keeps_newer_entries() {
        let mut journal = OutcomeJournal::new(4);
        // seq 10 is in cold custody: no entry yet (§10.2).
        for seq in 11..=13 {
            journal.record(seq, FrameOutcome::Delivered);
        }
        // Deferred outcome for 10 arrives after the newer ones.
        journal.record(10, FrameOutcome::Dropped { reason: 0 });

        assert_eq!(journal.lookup(10), Some(FrameOutcome::Dropped { reason: 0 }));
        assert_eq!(journal.lookup(11), Some(FrameOutcome::Delivered));
        assert_eq!(journal.lookup(13), Some(FrameOutcome::Delivered));
        assert_eq!(journal.misses(), 0);
    }

    #[test]
    fn eviction_follows_publication_order_not_sequence_order() {
        let mut journal = OutcomeJournal::new(2);
        journal.record(20, FrameOutcome::Delivered);
        journal.record(10, FrameOutcome::Dropped { reason: 1 }); // late cold write
        journal.record(30, FrameOutcome::Delivered); // evicts 20, not 10

        assert_eq!(journal.lookup(20), None);
        assert_eq!(journal.lookup(10), Some(FrameOutcome::Dropped { reason: 1 }));
        assert_eq!(journal.lookup(30), Some(FrameOutcome::Delivered));
    }

    /// A replayed publication must not move the entry to the tail: doing so
    /// evicts a still-live neighbour one step earlier.
    #[test]
    fn republication_does_not_consume_window_capacity() {
        let mut journal = OutcomeJournal::new(2);
        journal.record(1, FrameOutcome::Delivered);
        journal.record(2, FrameOutcome::Delivered);
        journal.record(1, FrameOutcome::Delivered); // replay of a duplicate Ack
        journal.record(3, FrameOutcome::Delivered); // must evict 1, not 2

        assert_eq!(journal.len(), 2);
        assert_eq!(journal.peek(2), Some(FrameOutcome::Delivered));
        assert_eq!(journal.peek(3), Some(FrameOutcome::Delivered));
    }
    
    /// Without the cold path the retained set is exactly the credit window,
    /// so no frame still unacked at the peer can lose its evidence.
    #[test]
    fn in_order_publications_retain_the_whole_credit_window() {
        let mut journal = OutcomeJournal::new(4);
        for seq in 1..=100u64 {
            journal.record(seq, FrameOutcome::Delivered);
        }
        for seq in 97..=100u64 {
            assert_eq!(journal.lookup(seq), Some(FrameOutcome::Delivered));
        }
        assert_eq!(journal.lookup(96), None);
    }

    #[test]
    fn misses_count_absent_sequences_only_and_peek_is_silent() {
        let mut journal = OutcomeJournal::new(2);
        journal.record(1, FrameOutcome::Delivered);

        assert_eq!(journal.peek(2), None);
        assert_eq!(journal.misses(), 0);

        assert_eq!(journal.lookup(1), Some(FrameOutcome::Delivered));
        assert_eq!(journal.misses(), 0);

        assert_eq!(journal.lookup(2), None);
        assert_eq!(journal.lookup(3), None);
        assert_eq!(journal.misses(), 2);
    }

    /// The dispatcher writes and the reader classifies through the same handle:
    /// one instance per direction, not one per task.
    #[test]
    fn shared_journal_is_usable_from_both_sides() {
        let j = shared_outcome_journal(2);

        lock_journal(&j).record(7, FrameOutcome::Delivered);

        assert_eq!(lock_journal(&j).lookup(7), Some(FrameOutcome::Delivered));
        assert_eq!(lock_journal(&j).misses(), 0);
        assert_eq!(lock_journal(&j).len(), 1);
    }

    #[test]
    fn poisoned_lock_is_recovered() {
        let j = shared_outcome_journal(2);
        let clone = Arc::clone(&j);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = clone.lock().unwrap();
            panic!("poison the journal mutex");
        }));

        // A lost entry is a legal "no evidence" state; a dead task is not.
        lock_journal(&j).record(1, FrameOutcome::Delivered);
        assert_eq!(lock_journal(&j).peek(1), Some(FrameOutcome::Delivered));
    }
}
