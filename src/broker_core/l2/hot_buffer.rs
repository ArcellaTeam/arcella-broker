// arcella-broker/src/broker_core/l2/hot_buffer.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

//! HotBuffer — bounded SPSC staging channel for incoming Data frames.
//!
//! # Architectural Role (L2 Spec v3 §8.6)
//!
//! Acts as the staging area between the `Frame reader` (producer) and
//! the `Ingress dispatcher` (consumer). 
//!
//! ## Key Invariants
//! 1. Capacity = hot_credit. Overflow indicates a protocol violation (§8.6.1).
//! 2. Terminal extraction: Once popped, the frame is never returned.
//! 3. SPSC ownership: Sender stays with Reader; Receiver is moved to Dispatcher.

use bytes::Bytes;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc;

/// Failure of a non-blocking staging insertion (L2 §8.6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TryPushError {
    /// Buffer is full. On a legitimate stream this is impossible: capacity
    /// equals the credit window. Treated as `protocol_violation` + teardown.
    Full,
    /// Consumer is gone (dispatcher terminated). Normal teardown, not a
    /// protocol violation.
    Closed,
}

/// A frame buffered in the hot path, awaiting terminal extraction.
#[derive(Debug)]
pub struct BufferedFrame {
    /// The session sequence number of this Data frame.
    pub session_sequence: u64,
    /// The destination address extracted from the Data payload.
    pub address: Bytes,
    /// The raw, serialized L3 messages (opaque to L2).
    pub messages_raw: Bytes,
}

/// Sender half of the HotBuffer. Owned exclusively by the Frame reader task.
///
/// Deliberately not `Clone`: the single-producer invariant (§4.6) is enforced
/// by ownership, not by convention. The underlying `mpsc::Sender` is clonable,
/// so deriving `Clone` here would silently admit a second producer.
#[derive(Debug)]
pub struct HotBufferSender {
    tx: mpsc::Sender<BufferedFrame>,
    /// Insertions rejected by overflow (§15.3 `hot_buffer_overflow_events`).
    /// Consumer closure is a normal teardown and is NOT counted (§8.6.1).
    overflow_events: AtomicU64,
}

impl HotBufferSender {
    /// Attempts to push a frame into the buffer.
    /// 
    /// # Returns
    /// - `Ok(())`: frame staged successfully.
    /// - `Err(TryPushError::Full)`: capacity equals the credit window, so this
    ///   is a protocol violation on a legitimate stream (L2 §8.6.1). Counted
    ///   in `overflow_events`.
    /// - `Err(TryPushError::Closed)`: dispatcher terminated — normal teardown.
    #[inline]
    pub fn try_push(&self, frame: BufferedFrame) -> Result<(), TryPushError> {
        // try_send is non-blocking and perfect for the reader task.
        self.tx.try_send(frame).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => {
                // Fatal, rare path: the counter and the event cost nothing
                // on the normal hot path.
                let total = self.overflow_events.fetch_add(1, Ordering::Relaxed) + 1;
                tracing::error!(
                    overflow_events = total,
                    "Hot Buffer overflow: credit window violated (§8.6.1)"
                );
                TryPushError::Full
            }
            mpsc::error::TrySendError::Closed(_) => TryPushError::Closed,
        })
    }

    /// Number of insertions rejected by overflow
    /// (§15.3 `hot_buffer_overflow_events`). Expected to stay 0.
    #[inline]
    pub fn overflow_events(&self) -> u64 {
        self.overflow_events.load(Ordering::Relaxed)
    }
} 

/// Receiver half of the HotBuffer. Moved by value into the Ingress dispatcher task.
#[derive(Debug)]
pub struct HotBufferReceiver {
    rx: mpsc::Receiver<BufferedFrame>,
    capacity: usize,
}

impl HotBufferReceiver {
    /// Extracts the next frame from the buffer asynchronously.
    /// 
    /// # Returns
    /// - `Some(BufferedFrame)`: The next frame in FIFO order.
    /// - `None`: The sender half has been dropped (normal teardown).
    #[inline]
    pub async fn pop(&mut self) -> Option<BufferedFrame> {
        self.rx.recv().await
    }

    /// Returns the capacity of the buffer (for diagnostics).
    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }      
}

/// Factory for creating a split HotBuffer.
pub struct HotBuffer;

impl HotBuffer {
    /// Creates a new bounded SPSC channel for hot path staging.
    /// 
    /// # Arguments
    /// * `capacity` — Must be > 0, typically `hot_credit` from `ServerLimits`.
    pub fn new(capacity: usize) -> (HotBufferSender, HotBufferReceiver) {
        assert!(capacity > 0, "HotBuffer capacity must be > 0");
        
        let (tx, rx) = mpsc::channel(capacity);
        (
            HotBufferSender {
                tx,
                overflow_events: AtomicU64::new(0),
            },
            HotBufferReceiver { rx, capacity },
        )
    }
}

#[cfg(test)]
mod     tests {
    use super::*;

    #[tokio::test]
    async fn test_spsc_behavior() {
        let (sender, mut receiver) = HotBuffer::new(2);
        
        assert!(sender.try_push(BufferedFrame {
            session_sequence: 1,
            address: Bytes::from("test"),
            messages_raw: Bytes::from("msg"),
        }).is_ok());
        
        assert!(sender.try_push(BufferedFrame {
            session_sequence: 2,
            address: Bytes::from("test"),
            messages_raw: Bytes::from("msg"),
        }).is_ok());

        // Third push should fail (capacity = 2)
        assert_eq!(
            sender.try_push(BufferedFrame {
                session_sequence: 3,
                address: Bytes::from("test"),
                messages_raw: Bytes::from("msg"),
            }),
            Err(TryPushError::Full)
        );

        let frame = receiver.pop().await.unwrap();
        assert_eq!(frame.session_sequence, 1);
        
        let frame = receiver.pop().await.unwrap();
        assert_eq!(frame.session_sequence, 2);

        drop(receiver);
        assert_eq!(
            sender.try_push(BufferedFrame {
                session_sequence: 4,
                address: Bytes::from("test"),
                messages_raw: Bytes::from("msg"),
            }),
            Err(TryPushError::Closed)
        );        
    }

    fn frame(seq: u64) -> BufferedFrame {
        BufferedFrame {
            session_sequence: seq,
            address: Bytes::from("test"),
            messages_raw: Bytes::from("msg"),
        }
    }

    /// §15.3: overflow is counted; consumer closure (teardown) is not.
    #[tokio::test]
    async fn overflow_is_counted_closed_is_not() {
        let (sender, mut receiver) = HotBuffer::new(1);
        assert_eq!(sender.overflow_events(), 0);

        sender.try_push(frame(1)).unwrap();
        assert_eq!(sender.try_push(frame(2)), Err(TryPushError::Full));
        assert_eq!(sender.overflow_events(), 1);

        let _ = receiver.pop().await;
        drop(receiver);

        assert_eq!(sender.try_push(frame(3)), Err(TryPushError::Closed));
        assert_eq!(sender.overflow_events(), 1);
    }
}
