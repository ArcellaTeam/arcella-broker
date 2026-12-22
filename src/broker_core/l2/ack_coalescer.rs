// arcella-broker/src/broker_core/l2/ack_coalescer.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

//! Acknowledgment coalescing for the writer actor (L2 §7.4).
//!
//! The Ingress dispatcher publishes one `ControlCommand::Ack` per resolved
//! frame. Emitting each of them as a separate `Single` frame costs one wire
//! frame per Data frame. This coalescer folds a contiguous run of resolved
//! sequences into a single `CumulativeAck` (§7.4.1, mode 0x1).
//!
//! # Ownership
//!
//! Owned exclusively by the writer actor of one direction. No synchronization:
//! every method takes `&mut self`.
//!
//! # Why Drop must be recorded too
//!
//! `CumulativeAck(N)` tells the peer "every slot ≤ N is free". A dropped frame
//! also frees its slot, but the peer MUST be notified through `Drop` first
//! (§9.6.2: releasing a slot without notifying L3 is forbidden). The writer
//! emits `Drop` immediately, before any flush, so a later cumulative watermark
//! may safely pass it. `record_drop` marks the sequence as `Dropped`, which lets
//! the prefix walk advance over it without claiming delivery.
//!
//! # Holes (cold custody, Stage 10)
//!
//! Sequences resolved above a hole are published individually so the peer's
//! window is freed, but they are retained: when the hole is finally resolved,
//! the prefix walk must still be able to pass them. States are `Pending`
//! (not yet on the wire), `Published` (individual `Ack` already sent) and
//! `Dropped` (`Drop` already sent). Absorbing `Published` entries into the
//! prefix switches the flush to `CumulativeAck`: the watermark then also
//! covers any individual Ack the control lane may have dropped (§13.5.4).
//!
//! # Memory
//!
//! `resolved` holds only sequences above the published watermark that the peer
//! may still hold in its `UnackedBuffer`. That set is bounded by the peer's
//! `hot_credit`, so memory is O(1) per direction.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::broker_core::transport::ControlCommand;

/// Default flush period. Short enough not to stall the peer's window.
pub const DEFAULT_ACK_FLUSH_INTERVAL_MS: u64 = 1;

/// Upper bound on the threshold derived from `hot_credit`.
const MAX_FLUSH_THRESHOLD: usize = 250;

/// What the writer must do after `record_ack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckAction {
    /// Buffered. Flush on the timer or when the threshold is reached.
    Buffer,
    /// Threshold reached — flush before awaiting the next command.
    Flush,
    /// The sequence is already covered by a published watermark or was already
    /// sent individually. This is a re-publication for a peer retransmission
    /// (§13.4.4): emit `Single` immediately, do not buffer.
    Republish,
}

/// Publication state of a resolved sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvedState {
    /// Resolved as delivered, not yet on the wire.
    Pending,
    /// An individual `Ack` for this sequence is already on the wire.
    Published,
    /// `Drop` already sent by the writer: frees the peer's slot,
    /// but must never be reported as delivered.
    Dropped,
}

/// Folds per-frame Acks into cumulative acknowledgments.
#[derive(Debug)]
pub struct AckCoalescer {
    /// Highest sequence the peer no longer needs an Ack for.
    cumulative_sent: u64,

    /// Resolved sequences above `cumulative_sent`, ascending.
    resolved: BTreeMap<u64, ResolvedState>,

    /// Pending count at which a flush is forced.
    flush_threshold: usize,

    /// Flush period for the writer's timer.
    flush_interval: Duration,

    // Metrics (§15.3 style; exported in Stage 9).
    acks_recorded: u64,
    drops_recorded: u64,
    republished: u64,
    cumulative_frames: u64,
    single_frames: u64,
}

impl AckCoalescer {
    /// Creates a coalescer with explicit parameters.
    ///
    /// `flush_threshold` is clamped to at least 1. It MUST NOT exceed the
    /// incoming `hot_credit`, otherwise the peer's window could fill up before
    /// the first flush and stall until the timer fires.
    pub fn new(flush_interval: Duration, flush_threshold: usize) -> Self {
        Self {
            cumulative_sent: 0,
            resolved: BTreeMap::new(),
            flush_threshold: flush_threshold.max(1),
            flush_interval,
            acks_recorded: 0,
            drops_recorded: 0,
            republished: 0,
            cumulative_frames: 0,
            single_frames: 0,
        }
    }

    /// Derives parameters from the incoming credit window.
    ///
    /// A quarter of the window keeps the peer supplied with credits while still
    /// batching bursts. Small windows (<= 4) collapse to a threshold of 1, i.e.
    /// every Ack is flushed immediately — latency matters more than framing
    /// overhead when the window is tiny.
    pub fn with_window(hot_credit: u32) -> Self {
        let threshold = (hot_credit as usize / 2).clamp(1, MAX_FLUSH_THRESHOLD);
        Self::new(
            Duration::from_millis(DEFAULT_ACK_FLUSH_INTERVAL_MS),
            threshold,
        )
    }

    /// Records a delivered frame.
    pub fn record_ack(&mut self, sequence: u64) -> AckAction {
        self.acks_recorded += 1;

        if sequence <= self.cumulative_sent {
            self.republished += 1;
            return AckAction::Republish;
        }

        match self.resolved.get(&sequence) {
            // Already queued — nothing new to publish.
            Some(ResolvedState::Pending) => return AckAction::Buffer,
            // Already resolved on the wire: the peer is asking again.
            // A dropped sequence is re-published as `Drop` by the duplicate
            // classifier (§13.4.4), so this arm is unreachable from a correct
            // dispatcher for `Dropped`; kept as a defensive no-op path.
            Some(_) => {
                self.republished += 1;
                return AckAction::Republish;
            }
            None => {}
        }

        self.resolved.insert(sequence, ResolvedState::Pending);

        if self.resolved.len() >= self.flush_threshold {
            AckAction::Flush
        } else {
            AckAction::Buffer
        }
    }

    /// Records a dropped frame whose `Drop` the writer is emitting right now.
    ///
    /// The sequence becomes `Dropped`: the prefix walk may pass it, but it
    /// must never be reported as delivered.
    pub fn record_drop(&mut self, sequence: u64) {
        self.drops_recorded += 1;
        if sequence <= self.cumulative_sent {
            return;
        }
        self.resolved.insert(sequence, ResolvedState::Dropped);
    }

    /// Notes an externally produced `CumulativeAck` that the writer is sending.
    ///
    /// Keeps the internal watermark consistent with the wire and prunes the
    /// covered entries.
    pub fn note_cumulative_published(&mut self, sequence: u64) {
        if sequence <= self.cumulative_sent {
            return;
        }
        self.cumulative_sent = sequence;
        // Keep only the entries strictly above the new watermark.
        self.resolved = self.resolved.split_off(&(sequence + 1));
        self.cumulative_frames += 1;
    }

    /// `true` while a flush may still produce work. O(1).
    #[inline]
    pub fn has_pending(&self) -> bool {
        !self.resolved.is_empty()
    }

    /// Flush period for the writer's timer.
    #[inline]
    pub fn flush_interval(&self) -> Duration {
        self.flush_interval
    }

    /// Highest sequence already resolved on the wire.
    #[inline]
    pub fn cumulative_sent(&self) -> u64 {
        self.cumulative_sent
    }

    /// Appends the commands to publish into `out`.
    ///
    /// The caller reuses one buffer across flushes, so the steady state performs
    /// no allocation.
    pub fn flush_into(&mut self, out: &mut Vec<ControlCommand>) {
        if self.resolved.is_empty() {
            return;
        }

        // Walk the contiguous prefix of resolved sequences.
        let mut next = self.cumulative_sent + 1;
        let mut acked_in_run = 0u64;
        let mut absorbed_published = 0u64;
        let mut last_acked = 0u64;
        while let Some(state) = self.resolved.remove(&next) {
            match state {
                ResolvedState::Pending => {
                    acked_in_run += 1;
                    last_acked = next;
                }
                ResolvedState::Published => absorbed_published += 1,
                ResolvedState::Dropped => {}
            }
            next += 1;
        }
        let new_cumulative = next - 1;

        if new_cumulative > self.cumulative_sent {
            self.cumulative_sent = new_cumulative;
            if acked_in_run == 0 {
                // Only drops / already-acked entries: nothing left to publish.
            } else if acked_in_run == 1 && absorbed_published == 0 {
                // The run is exactly one fresh Ack (possibly followed by drops).
                // `Single` has the same wire size and keeps the semantics explicit.
                out.push(ControlCommand::Ack { sequence: last_acked });
                self.single_frames += 1;
            } else {
                // Several fresh Acks, or the prefix absorbs sequences already
                // acked individually: a cumulative watermark consolidates them
                // and heals a lost individual Ack (§13.5.4).
                out.push(ControlCommand::CumulativeAck {
                    cumulative_sequence: new_cumulative,
                });
                self.cumulative_frames += 1;
            }
        }

        // Everything left sits above a hole. Publish pending Acks individually
        // to free the peer's slots, but retain them so a later prefix walk can
        // pass them once the hole is resolved.
        for (&sequence, state) in self.resolved.iter_mut() {
            if *state == ResolvedState::Pending {
                out.push(ControlCommand::Ack { sequence });
                *state = ResolvedState::Published;
                self.single_frames += 1;
            }
        }
    }

    /// Convenience wrapper for tests.
    pub fn flush(&mut self) -> Vec<ControlCommand> {
        let mut out = Vec::new();
        self.flush_into(&mut out);
        out
    }

    // === Metrics ===

    #[inline]
    pub fn acks_recorded(&self) -> u64 {
        self.acks_recorded
    }

    #[inline]
    pub fn drops_recorded(&self) -> u64 {
        self.drops_recorded
    }

    #[inline]
    pub fn republished(&self) -> u64 {
        self.republished
    }

    #[inline]
    pub fn cumulative_frames(&self) -> u64 {
        self.cumulative_frames
    }

    #[inline]
    pub fn single_frames(&self) -> u64 {
        self.single_frames
    }

    /// Ack frames emitted in total.
    #[inline]
    pub fn frames_sent(&self) -> u64 {
        self.cumulative_frames + self.single_frames
    }

    /// Resolved frames per emitted Ack frame. 1.0 means no compression.
    pub fn compression_ratio(&self) -> f64 {
        let frames = self.frames_sent();
        if frames == 0 {
            return 1.0;
        }
        (self.acks_recorded + self.drops_recorded) as f64 / frames as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coalescer(threshold: usize) -> AckCoalescer {
        AckCoalescer::new(Duration::from_millis(1), threshold)
    }

    fn cumulative(cmd: &ControlCommand) -> Option<u64> {
        match cmd {
            ControlCommand::CumulativeAck { cumulative_sequence } => Some(*cumulative_sequence),
            _ => None,
        }
    }

    fn single(cmd: &ControlCommand) -> Option<u64> {
        match cmd {
            ControlCommand::Ack { sequence } => Some(*sequence),
            _ => None,
        }
    }

    #[test]
    fn contiguous_run_becomes_one_cumulative_ack() {
        let mut c = coalescer(64);
        for seq in 1..=100 {
            c.record_ack(seq);
        }

        let out = c.flush();
        assert_eq!(out.len(), 1);
        assert_eq!(cumulative(&out[0]), Some(100));
        assert_eq!(c.cumulative_sent(), 100);
        assert_eq!(c.cumulative_frames(), 1);
        assert_eq!(c.single_frames(), 0);
        assert!(!c.has_pending());
    }

    /// A run of exactly one Ack stays `Single`: same wire size, clearer semantics.
    #[test]
    fn single_ack_run_stays_single() {
        let mut c = coalescer(1);
        assert_eq!(c.record_ack(1), AckAction::Flush);

        let out = c.flush();
        assert_eq!(out.len(), 1);
        assert_eq!(single(&out[0]), Some(1));
        assert_eq!(c.cumulative_sent(), 1);
        assert_eq!(c.single_frames(), 1);
        assert_eq!(c.cumulative_frames(), 0);
    }

    #[test]
    fn threshold_is_reported() {
        let mut c = coalescer(3);
        assert_eq!(c.record_ack(1), AckAction::Buffer);
        assert_eq!(c.record_ack(2), AckAction::Buffer);
        assert_eq!(c.record_ack(3), AckAction::Flush);
    }

    /// A drop must never be reported as delivered, but the watermark may pass it.
    #[test]
    fn drop_is_not_acked_but_advances_the_watermark() {
        let mut c = coalescer(64);
        c.record_ack(1);
        c.record_drop(2);
        c.record_ack(3);

        let out = c.flush();
        assert_eq!(out.len(), 1);
        assert_eq!(cumulative(&out[0]), Some(3));
        assert_eq!(c.cumulative_sent(), 3);
    }

    /// Only a drop in the run: nothing to emit, watermark still advances.
    #[test]
    fn drop_only_run_emits_nothing() {
        let mut c = coalescer(64);
        c.record_drop(1);
        assert!(c.has_pending());

        let out = c.flush();
        assert!(out.is_empty());
        assert_eq!(c.cumulative_sent(), 1);
    }

    /// A single Ack followed by a drop must Ack the delivered sequence, not the drop.
    #[test]
    fn single_ack_before_drop_acks_the_right_sequence() {
        let mut c = coalescer(64);
        c.record_ack(1);
        c.record_drop(2);

        let out = c.flush();
        assert_eq!(out.len(), 1);
        assert_eq!(single(&out[0]), Some(1));
        assert_eq!(c.cumulative_sent(), 2);
    }

    #[test]
    fn hole_publishes_singles_and_keeps_them_for_a_later_walk() {
        let mut c = coalescer(64);
        c.record_ack(1);
        c.record_ack(2);
        // 3 is unresolved (cold custody).
        c.record_ack(4);
        c.record_ack(5);

        let out = c.flush();
        // CumulativeAck(2) + Single(4) + Single(5)
        assert_eq!(out.len(), 3);
        assert_eq!(cumulative(&out[0]), Some(2));
        assert_eq!(single(&out[1]), Some(4));
        assert_eq!(single(&out[2]), Some(5));
        assert_eq!(c.cumulative_sent(), 2);

        // The hole is resolved as a drop: the walk must pass 4 and 5.
        c.record_drop(3);
        c.record_ack(6);
        let out = c.flush();
        assert_eq!(out.len(), 1);
        assert_eq!(cumulative(&out[0]), Some(6));
        assert_eq!(c.cumulative_sent(), 6);
        assert!(!c.has_pending());
    }

    #[test]
    fn duplicate_pending_ack_is_buffered_once() {
        let mut c = coalescer(64);
        c.record_ack(7);
        assert_eq!(c.record_ack(7), AckAction::Buffer);
        assert_eq!(c.acks_recorded(), 2);

        let out = c.flush();
        assert_eq!(out.len(), 1);
        assert_eq!(single(&out[0]), Some(7));
    }

    /// A retransmission below the watermark must be answered, not swallowed.
    #[test]
    fn covered_sequence_requests_republish() {
        let mut c = coalescer(64);
        for seq in 1..=10 {
            c.record_ack(seq);
        }
        c.flush();

        assert_eq!(c.record_ack(5), AckAction::Republish);
        assert_eq!(c.record_ack(10), AckAction::Republish);
        assert_eq!(c.republished(), 2);
        assert!(!c.has_pending());
    }

    #[test]
    fn individually_published_sequence_requests_republish() {
        let mut c = coalescer(64);
        c.record_ack(1);
        c.record_ack(3); // hole at 2
        c.flush();       // Single(1) + Single(3)

        assert_eq!(c.record_ack(3), AckAction::Republish);
    }

    #[test]
    fn external_cumulative_prunes_and_advances() {
        let mut c = coalescer(64);
        c.record_ack(1);
        c.record_ack(2);
        c.record_ack(5);

        c.note_cumulative_published(4);
        assert_eq!(c.cumulative_sent(), 4);

        let out = c.flush();
        assert_eq!(out.len(), 1);
        assert_eq!(single(&out[0]), Some(5));
    }

    #[test]
    fn empty_flush_is_a_noop() {
        let mut c = coalescer(8);
        assert!(c.flush().is_empty());
        assert!(!c.has_pending());
        assert_eq!(c.compression_ratio(), 1.0);
    }

    #[test]
    fn window_derived_threshold_never_exceeds_the_window() {
        for hot in [1u32, 2, 4, 5, 50, 100, 1000] {
            let c = AckCoalescer::with_window(hot);
            assert!(c.flush_threshold <= hot as usize);
            assert!(c.flush_threshold >= 1);
        }
    }

    #[test]
    fn compression_ratio_reflects_batching() {
        let mut c = coalescer(64);
        for seq in 1..=100 {
            c.record_ack(seq);
        }
        c.flush();
        assert_eq!(c.frames_sent(), 1);
        assert_eq!(c.compression_ratio(), 100.0);
    }

    #[test]
    fn flush_into_reuses_the_buffer() {
        let mut c = coalescer(64);
        let mut buf = Vec::with_capacity(8);

        c.record_ack(1);
        c.record_ack(2);
        c.flush_into(&mut buf);
        assert_eq!(buf.len(), 1);

        buf.clear();
        c.record_ack(3);
        c.record_ack(4);
        c.flush_into(&mut buf);
        assert_eq!(buf.len(), 1);
        assert_eq!(cumulative(&buf[0]), Some(4));
    }
}
