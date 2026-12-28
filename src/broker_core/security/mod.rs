// arcella-broker/src/broker_core/security/mod.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

#[cfg(feature = "ipc")]
mod handshake;
mod session_context;

#[cfg(feature = "ipc")]
mod client_session_context;

#[cfg(feature = "ipc")]
mod server_session_context;

#[cfg(all(feature = "server", unix))]
mod session_manager;

#[cfg(feature = "ipc")]
pub use handshake::{HandshakeError, HandshakeHandler};
pub use session_context::{SessionContext, SessionContextInner};

#[cfg(feature = "ipc")]
pub use client_session_context::ClientSessionContext;

#[cfg(feature = "ipc")]
pub use server_session_context::ServerSessionContext;

#[cfg(all(feature = "server", unix))]
pub use session_manager::SessionManager;

#[cfg(all(test, feature = "ipc", unix))]
mod integration_test;
