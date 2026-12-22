// arcella-broker/src/server/handshake.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

//! Handshake phase: Hello → Welcome → AuthResponse → AuthResult → CreditGrant.
//!
//! On successful completion the session is registered in `SessionManager`,
//! a `HotBuffer` is created, and the endpoint is upgraded to
//! `IPCEndpoint::from_authenticated_transport`.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::broker_core::l2::{HotBuffer, HotBufferReceiver, SessionState};
use crate::broker_core::security::{
    HandshakeError,
    HandshakeHandler,
    ServerSessionContext,
    SessionManager,
};
use crate::broker_core::transport::{
    build_pong_frame,
    IPCEndpoint,
    IPCFramedStream,
    PongEcho,
    TransportError,
};
use crate::protocol::{
    Frame, FrameType,
    payloads::{HelloPayload, AuthResponsePayload},
    create_error_frame,
    utils::validate_address,
};

/// Performs the handshake protocol: Hello → Welcome → AuthResponse → AuthResult.
///
/// Returns `(IPCEndpoint, Arc<ServerSessionContext>, HotBufferReceiver)` on
/// successful authentication. On any error the connection must be closed by
/// the caller.
pub async fn perform_handshake<S>(
    stream: S,
    handshake_handler: &HandshakeHandler,
    session_manager: &SessionManager,
) -> Result<(IPCEndpoint<S>, Arc<ServerSessionContext>, HotBufferReceiver), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    // 1. Create the transport for exchanging control frames.
    let mut transport = IPCFramedStream::new(stream);

    // 2. Receive Hello from the client (with Ping support for keep-alive)
    let hello_frame = recv_handshake_frame(&mut transport).await?;

    if hello_frame.frame_type != FrameType::Hello as u8 {
        tracing::warn!(
            frame_type = hello_frame.frame_type,
            "Unexpected frame during handshake (expected Hello)"
        );

        let err_msg = format!("Expected Hello, got frame type 0x{:02x}", hello_frame.frame_type);
        let err_frame = create_error_frame(400u16, &err_msg);
        let _ = transport.send(err_frame).await;

        return Err(HandshakeError::UnexpectedFrame(err_msg).into());
    }
    let mut payload = hello_frame.payload.clone();
    let hello = HelloPayload::decode(&mut payload)?;
    tracing::debug!("Received Hello from client");

    // 3. Process Hello → Welcome
    let welcome = handshake_handler.process_hello(&hello)?;

    let welcome_frame = Frame::new(FrameType::Welcome as u8, welcome.encode());
    transport.send(welcome_frame).await?;
    tracing::debug!(
        session_id = welcome.session_id,
        "Sent Welcome"
    );

    let limits = welcome.limits.clone();

    // 4. Receive AuthResponse from the client
    let auth_response_frame = recv_handshake_frame(&mut transport).await?;
    if auth_response_frame.frame_type != FrameType::AuthResponse as u8 {
        let err_msg = format!(
            "Expected AuthResponse (0x05), got frame type 0x{:02x}",
            auth_response_frame.frame_type
        );

        tracing::warn!(
            frame_type = auth_response_frame.frame_type,
            "Unexpected frame during handshake (expected AuthResponse)"
        );

        let err_frame = create_error_frame(400u16, &err_msg);
        let _ = transport.send(err_frame).await;

        return Err(HandshakeError::UnexpectedFrame(err_msg).into());
    }
    let mut auth_response_bytes = auth_response_frame.payload.clone();
    let auth_response = AuthResponsePayload::decode(&mut auth_response_bytes)
        .map_err(|e| TransportError::Protocol(e.into()))?;
    tracing::debug!(
        session_id = welcome.session_id,
        "Received AuthResponse from client"
    );

    // 5. Process AuthResponse → AuthResult
    let auth_result = handshake_handler
        .process_auth_response(welcome.session_id, &auth_response)
        .map_err(|e| TransportError::Session(e.to_string()))?;

    let auth_result_frame = Frame::new(FrameType::AuthResult as u8, auth_result.encode());
    transport.send(auth_result_frame).await?;
    tracing::debug!(
        session_id = welcome.session_id,
        "Sent AuthResult"
    );

    // 6. Checking the authentication status
    if auth_result.status != 0 {
        return Err(TransportError::Session(format!(
            "Authentication failed with status: {}",
            auth_result.status
        )));
    }

    // 7. Register the session in SessionManager
    let prefix_str = std::str::from_utf8(&hello.auth_data)
        .map_err(HandshakeError::InvalidSourcePrefixUtf8)?;

								
    validate_address(prefix_str).map_err(HandshakeError::InvalidSourcePrefixFormat)?;

    // The supervisor asserts `hot_credit > 0` when sizing the control lane,
    // and HotBuffer::new panics on zero. Reject it here, at the trust boundary.
    if limits.hot_credit == 0 {
        return Err(TransportError::Session(
            "ServerLimits.hot_credit must be > 0".to_string(),
        ));
    }
    let hot_capacity = limits.hot_credit as usize;

    let l2_state = Arc::new(SessionState::new(1));
    let (hot_tx, hot_rx) = HotBuffer::new(hot_capacity);

    let session_ctx = session_manager.register_session(
        welcome.session_id,
        welcome.session_token,
        limits,
        Arc::clone(&l2_state),
        prefix_str.to_string(),
        Arc::new(hot_tx),
    );

    tracing::debug!(
        session_id = welcome.session_id,
        "Registered new session"
    );

    // 8. Creating an endpoint bound to ServerSessionContext
    let endpoint = IPCEndpoint::from_authenticated_transport(transport, &session_ctx).await?;
    tracing::debug!(
        session_id = welcome.session_id,
        "Credit exchange completed"
    );

    Ok((endpoint, session_ctx, hot_rx))
}

/// Helper function for reading frames during the handshake.
/// Automatically handles Ping frames (responding with Pong) and returns
/// the next meaningful frame (Hello, AuthResponse, etc.)
pub async fn recv_handshake_frame<S>(
    transport: &mut IPCFramedStream<S>,
) -> Result<Frame, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    loop {
        let frame = transport.recv().await?
            .ok_or_else(|| {
                TransportError::Io(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "Connection closed during handshake",
                ))
            }
        )?;

        if frame.frame_type == FrameType::Ping as u8 {
            let response_timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let echo = PongEcho::from_ping_payload(&frame.payload, response_timestamp)
                .ok_or_else(|| {
                    TransportError::Session(
                        "malformed Ping payload during handshake".to_string(),
                    )
                })?;
            transport.send(build_pong_frame(echo)).await?;
            tracing::debug!("Replied with Pong during handshake");
            continue;
        }

        return Ok(frame);
    }
}
