// arcella-broker/src/l2/mod.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

#[cfg(all(feature = "ipc", unix))]
mod ack_coalescer;
mod credit_manager;
mod credit_pool;
mod delivery_failure;
mod drop_cooldown;
#[cfg(all(feature = "ipc", unix))]
mod ingress_dispatcher;
mod hot_buffer;
mod outcome_journal;
mod session;
mod unacked_buffer;

#[cfg(all(feature = "ipc", unix))]
pub use ack_coalescer::{AckAction, AckCoalescer, DEFAULT_ACK_FLUSH_INTERVAL_MS};
pub use credit_manager::CreditManager;
pub use credit_pool::CreditPool;
pub use delivery_failure::{DeliveryFailure, DeliveryFailureSink, DropReason};
pub use drop_cooldown::DropCooldownTracker;
pub use hot_buffer::{HotBuffer, HotBufferSender, HotBufferReceiver, BufferedFrame, TryPushError};
#[cfg(all(feature = "ipc", unix))]
pub use ingress_dispatcher::IngressDispatcher;
pub use outcome_journal::{
    FrameOutcome, 
    OutcomeJournal, 
    SharedOutcomeJournal,
    lock_journal,
    shared_outcome_journal,
};
pub use session::{IncomingClassification, SequenceGuard, SessionState};
pub use unacked_buffer::{UnackedBuffer, UnackedBufferError};

#[cfg(test)]
mod integration_test;
