// arcella-broker/src/broker_core/transport/ipc/egress.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

use bytes::Bytes;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::protocol::Message;

use super::super::channel::{
    create_generic_channel,
    Receiver,
    Sender,
    SendError,
    TrySendError,
};

// ============================================================================
// EgressCommand
// ============================================================================

#[derive(Debug, Clone)]
pub enum EgressCommand {
    Data {
        /// Destination address (opaque to L2).
        address: Bytes,
        /// L3 messages to bundle into this frame.
        messages: Vec<Message>,
    },
}

// ============================================================================
// EgressTx / EgressRx
// ============================================================================

#[derive(Debug, Clone)]
pub struct EgressTx {
    inner: Sender<EgressCommand>,
    cancel_token: CancellationToken,
}

impl EgressTx {
    /// Returns the capacity of the underlying egress channel.
    ///
    /// Used by `ResolvedEndpoint::send()` to populate the `index` field
    /// of `UnackedBufferError::SlotOccupied` when the egress queue is full.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }
}

/// Consumer side, owned by the writer actor.
pub struct EgressRx {
    inner: Receiver<EgressCommand>,
    cancel_token: CancellationToken,
}

pub fn create_egress_channel(
    outgoing_hot_credit: NonZeroUsize,
    cancel_token: CancellationToken,
) -> (EgressTx, EgressRx) {
    let (tx, rx) = create_generic_channel(outgoing_hot_credit.get(), cancel_token.clone());

    (
        EgressTx {
            inner: tx,
            cancel_token: cancel_token.clone(),
        },
        EgressRx {
            inner: rx,
            cancel_token,
        },
    )
}

impl EgressTx {

    pub async fn send_data(
        &self,
        address: Bytes,
        messages: Vec<Message>,
    ) -> Result<(), SendError<EgressCommand>> {
        self.inner.send(EgressCommand::Data { address, messages }).await
    }

    #[inline]
    pub fn try_send_data(
        &self,
        address: Bytes,
        messages: Vec<Message>,
    ) -> Result<(), TrySendError<EgressCommand>> {
        self.inner
            .try_send(EgressCommand::Data { address, messages })
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    #[inline]
    pub fn cancel_token(&self) -> &CancellationToken {
        &self.cancel_token
    } 
}

impl EgressRx {
    pub async fn recv(&mut self) -> Option<EgressCommand> {
        self.inner.recv().await
    }

    #[inline]
    pub fn try_recv(&mut self) -> Option<EgressCommand> {
        self.inner.try_recv().ok()
    }

    #[inline]
    pub fn cancel_token(&self) -> &CancellationToken {
        &self.cancel_token
    }            
}

#[derive(Debug, Default)]
pub struct CreditCoalescer {
    /// A hot credit return is pending publication.
    pending_hot: AtomicBool,

    /// A cold credit return is pending publication (Stage 10).
    pending_cold: AtomicBool,

    /// Wakes the writer when a return becomes pending.
    wake: Notify,    
}

impl CreditCoalescer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Signals that one or more hot credits were returned to the peer.
    /// Idempotent: repeated signals before the writer drains collapse into one.
    #[inline]
    pub fn signal_hot_return(&self) {
        self.pending_hot.store(true, Ordering::Release);
        self.wake.notify_one();
    }

    /// Signals that one or more cold pool cells were returned (Stage 10).
    #[inline]
    pub fn signal_cold_return(&self) {
        self.pending_cold.store(true, Ordering::Release);
        self.wake.notify_one();
    }

    /// Atomically consumes the hot pending flag.
    /// Returns `true` if at least one hot return happened since the previous call.
    #[inline]
    pub fn take_pending_hot(&self) -> bool {
        self.pending_hot.swap(false, Ordering::AcqRel)
    }

    /// Atomically consumes the cold pending flag.
    #[inline]
    pub fn take_pending_cold(&self) -> bool {
        self.pending_cold.swap(false, Ordering::AcqRel)
    }

    /// `true` if any return is pending publication.
    #[inline]
    pub fn has_pending(&self) -> bool {
        self.pending_hot.load(Ordering::Acquire)
            || self.pending_cold.load(Ordering::Acquire)
    }

    /// Waits until a return becomes pending. The future is registered by the
    /// writer *before* dispatching outcomes, so no wake is lost.
    pub async fn notified(&self) {
        self.wake.notified().await;
    }
}


// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::task::yield_now;

    fn nz(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).unwrap()
    }    

    fn channel(capacity: usize) -> (EgressTx, EgressRx, CancellationToken) {
        let token = CancellationToken::new();
        let (tx, rx) = create_egress_channel(nz(capacity), token.clone());  
        (tx, rx, token)
    }

    #[tokio::test]
    async fn egress_channel_send_and_recv() {
        let (tx, mut rx, _token) = channel(2);

        let addr = Bytes::from("test:address");
        let messages = vec![];
        
        tx.try_send_data(addr.clone(), messages).unwrap();

        match rx.recv().await {
            Some(EgressCommand::Data { address, messages: _ }) => {
                assert_eq!(address, addr);
            }
            _ => panic!("Expected Data command"),
        }
    }

    #[tokio::test]
    async fn egress_channel_bounded() {
        let (tx, _rx, _token) = channel(1);

        let addr = Bytes::from("test");
        let messages = vec![];

        tx.try_send_data(addr.clone(), messages.clone()).unwrap();

        let err = tx.try_send_data(addr, messages).unwrap_err();
        assert!(matches!(err, TrySendError::Full(_)));
    }

    #[tokio::test]
    async fn egress_channel_cancellation() {
        let (_tx, mut rx, token) = channel(2);
        token.cancel();
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn disconnected_when_writer_is_gone() {
        let (tx, rx, _token) = channel(2);
        drop(rx);

        assert!(tx.is_closed());
        let err = tx.try_send_data(Bytes::from("a"), vec![]).unwrap_err();
        assert!(matches!(err, TrySendError::Disconnected(_)));
    }

    #[tokio::test]
    async fn egress_lane_is_fifo() {
        let (tx, mut rx, _token) = channel(3);
        for a in ["a", "b", "c"] {
            tx.try_send_data(Bytes::from(a), vec![]).unwrap();
        }
        for a in ["a", "b", "c"] {
            match rx.recv().await {
                Some(EgressCommand::Data { address, .. }) => assert_eq!(address, Bytes::from(a)),
                None => panic!("unexpected end of lane"),
            }
        }
    }

    #[test]
    fn credit_coalescer_accumulates_and_drains() {
        let coalescer = CreditCoalescer::new();

        coalescer.signal_hot_return();
        coalescer.signal_hot_return(); // collapses into one flag
        assert!(coalescer.has_pending());

        assert!(coalescer.take_pending_hot());
        assert!(!coalescer.take_pending_hot()); // idempotent drain
        assert!(!coalescer.has_pending());
    }

    #[test]
    fn credit_coalescer_separate_hot_and_cold() {
        let coalescer = CreditCoalescer::new();

        coalescer.signal_hot_return();
        coalescer.signal_cold_return();

        assert!(coalescer.take_pending_hot());
        assert!(coalescer.take_pending_cold());
        assert!(!coalescer.has_pending());
    }

    #[tokio::test]
    async fn coalescer_wakes_the_writer() {
        let coalescer = std::sync::Arc::new(CreditCoalescer::new());

        let c2 = std::sync::Arc::clone(&coalescer);
        let handle = tokio::spawn(async move {
            c2.notified().await;
            c2.take_pending_hot()
        });
        yield_now().await;
        coalescer.signal_hot_return();
        assert!(handle.await.unwrap());
    }

    #[tokio::test]
    async fn coalescer_wake_is_not_lost_when_defer_precedes_await() {
        let coalescer = CreditCoalescer::new();
        coalescer.signal_hot_return();

        tokio::time::timeout(std::time::Duration::from_millis(200), coalescer.notified())
            .await
            .expect("stored permit must resolve immediately");
        assert!(coalescer.take_pending_hot());
    }

    #[tokio::test]
    async fn signal_without_pending_does_not_wake() {
        let coalescer = CreditCoalescer::new();
        assert!(!coalescer.has_pending());

        let woke = tokio::time::timeout(
            std::time::Duration::from_millis(20),
            coalescer.notified(),
        )
        .await;
        assert!(woke.is_err());
    }
}
