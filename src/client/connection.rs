// arcella-broker/src/client/connection.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

//! Client-side connection supervisor.
//!
//! Manages the lifecycle of an IPC connection to a remote broker:
//! - Spawns the writer actor as a background task
//! - Provides `RemoteHandle` for hybrid routing
//! - Coordinates shutdown via `CancellationToken`

use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::broker_core::security::{ClientSessionContext, SessionContext};
use crate::broker_core::transport::{
    create_control_channel,
    create_egress_channel,
    create_generic_channel,
    writer_actor,
    CreditCoalescer,
    ControlTx,
    IPCEndpoint,
    RemoteHandle,
    Sender,
    TransportError,
};
use crate::protocol::Frame;

/// Owns the background tasks and channels for a single IPC connection to a broker.
///
/// # Lifecycle
/// 1. Created via [`Self::spawn`] after successful handshake
/// 2. `RemoteHandle` is stored in `BrokerClient.remote` for hybrid routing
/// 3. [`Self::shutdown`] cancels the connection and waits for the writer to exit
pub struct ClientConnection {
    connection_token: CancellationToken,
    writer_handle: JoinHandle<Result<(), TransportError>>,
    
    // Kept alive so the channels don't close prematurely before the reader is spawned (Step 6).
    _ctrl_tx: ControlTx,
    _raw_frame_tx: Sender<Frame>,
}

impl ClientConnection {
    /// Spawns the writer actor for an authenticated endpoint.
    ///
    /// Returns the `ClientConnection` supervisor and the `RemoteHandle` to be
    /// stored in `BrokerClient` for hybrid routing.
    ///
    /// # Arguments
    /// * `endpoint` — authenticated `IPCEndpoint` after handshake completion
    /// * `session_ctx` — session context from the handshake
    /// * `max_retransmit_attempts` — local config parameter (§14)
    pub fn spawn<S>(
        endpoint: IPCEndpoint<S>,
        session_ctx: Arc<ClientSessionContext>,
        max_retransmit_attempts: u32,
    ) -> (Self, RemoteHandle)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let connection_token = CancellationToken::new();

        let limits = session_ctx.limits();
        let hot_credit = std::num::NonZeroUsize::new(limits.hot_credit as usize)
            .expect("hot_credit must be > 0");

        let (ctrl_tx, ctrl_rx) = create_control_channel(hot_credit, connection_token.clone());
        let (raw_frame_tx, raw_frame_rx) = 
            create_generic_channel::<Frame>(hot_credit.get(), connection_token.clone());
        let (egress_tx, egress_rx) = 
            create_egress_channel(hot_credit, connection_token.clone());

        let coalescer = Arc::new(CreditCoalescer::new());

        let (_reader, writer) = endpoint.split();

        let writer_ctx = Arc::clone(&session_ctx);
        let writer_token = connection_token.clone();
        let writer_coalescer = Arc::clone(&coalescer);
        
        let writer_handle = tokio::spawn(async move {
            writer_actor(
                writer,
                ctrl_rx,
                raw_frame_rx,
                egress_rx,
                writer_ctx,
                writer_token,
                writer_coalescer,
                max_retransmit_attempts,
            )
            .await
        });

        let remote_handle = RemoteHandle::new(egress_tx, session_ctx);

        let conn = Self {
            connection_token,
            writer_handle,
            _ctrl_tx: ctrl_tx,
            _raw_frame_tx: raw_frame_tx,
        };

        (conn, remote_handle)
    }

    /// Returns the cancellation token for this connection.
    pub fn connection_token(&self) -> &CancellationToken {
        &self.connection_token
    }

    /// Shuts down the connection and waits for the writer to exit.
    pub async fn shutdown(self) -> Result<(), TransportError> {
        self.connection_token.cancel();
        match self.writer_handle.await {
            Ok(res) => res,
            Err(e) => Err(TransportError::Internal(format!("writer task panicked: {}", e))),
        }
    }
}
