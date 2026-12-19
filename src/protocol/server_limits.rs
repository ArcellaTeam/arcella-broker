// arcella-broker/src/protocol/server_limits.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

//! Server limits advertised during the Welcome handshake.
//!
//! These limits define the resource boundaries for a single client session,
//! including frame sizes, credit allocations, and session lifetime.

use bytes::{Buf, BufMut, BytesMut};
use thiserror::Error;

pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16 * 1024 * 1024; // 16 MB
pub const DEFAULT_MAX_SESSIONS_PER_CLIENT: u32 = 100;
pub const DEFAULT_MAX_ADDRESSES_PER_SESSION: u32 = 1024;
pub const DEFAULT_HOT_CREDIT: u32 = 50;
pub const DEFAULT_COLD_CREDIT: u32 = 10;
pub const DEFAULT_CELL_TTL_MS: u32 = 50;
pub const DEFAULT_SESSION_TTL_MS: u32 = 3_600_000; // 1 hour
pub const DEFAULT_ACK_TIMEOUT_MS: u32 = 1_000;
pub const DEFAULT_DROP_COOLDOWN_MS: u32 = 100;
pub const DEFAULT_CREDIT_REFRESH_INTERVAL_MS: u32 = 15_000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ServerLimitsError {
    #[error("Insufficient data to read ServerLimits (expected 40 bytes)")]
    IncompleteData,

    #[error("hot_credit must be greater than zero")]
    ZeroHotCredit,

    #[error("max_frame_size too small: {0} bytes")]
    FrameSizeTooSmall(u32),

    #[error("ack_timeout_ms must be greater than zero")]
    ZeroAckTimeout,

    #[error("credit_refresh_interval_ms must be greater than zero")]
    ZeroCreditRefreshInterval,    
}

/// Server limits advertised to the client during the Welcome handshake.
///
/// All fields are `u32` and encoded in Little-Endian. The total encoded size
/// is fixed at 40 bytes (10 fields × 4 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerLimits {
    /// Maximum payload size for a single frame (default: 16 MB).
    pub max_frame_size: u32,
    /// Maximum number of concurrent sessions per client.
    pub max_sessions_per_client: u32,
    /// Maximum number of addresses per session.
    pub max_addresses_per_session: u32,
    /// Hot credit: max in-flight frames per free address (pipelining).
    pub hot_credit: u32,
    /// Cold credit: max buffer cells for blocked addresses (backpressure).
    pub cold_credit: u32,
    /// Time-to-live for a buffer cell in milliseconds.
    pub cell_ttl_ms: u32,
    /// Session lifetime in milliseconds (default: 1 hour).
    pub session_ttl_ms: u32,
    /// Timeout for waiting for an Ack/Drop before retransmission.
    pub ack_timeout_ms: u32,
    /// Cooldown period after a Drop frame before sending to the same address.
    pub drop_cooldown_ms: u32,
    /// Interval for periodic CreditGrant refresh snapshots.
    pub credit_refresh_interval_ms: u32,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_sessions_per_client: DEFAULT_MAX_SESSIONS_PER_CLIENT,
            max_addresses_per_session: DEFAULT_MAX_ADDRESSES_PER_SESSION,
            hot_credit: DEFAULT_HOT_CREDIT,
            cold_credit: DEFAULT_COLD_CREDIT,
            cell_ttl_ms: DEFAULT_CELL_TTL_MS,
            session_ttl_ms: DEFAULT_SESSION_TTL_MS,
            ack_timeout_ms: DEFAULT_ACK_TIMEOUT_MS,
            drop_cooldown_ms: DEFAULT_DROP_COOLDOWN_MS,
            credit_refresh_interval_ms: DEFAULT_CREDIT_REFRESH_INTERVAL_MS,
        }
    }
}

impl ServerLimits {
    /// Fixed encoded size: 10 fields × 4 bytes = 40 bytes.
    pub const ENCODED_SIZE: usize = 40;

    /// Encodes the limits into the destination buffer (Little-Endian).
    pub fn encode(&self, dst: &mut BytesMut) {
        dst.put_u32_le(self.max_frame_size);
        dst.put_u32_le(self.max_sessions_per_client);
        dst.put_u32_le(self.max_addresses_per_session);
        dst.put_u32_le(self.hot_credit);
        dst.put_u32_le(self.cold_credit);
        dst.put_u32_le(self.cell_ttl_ms);
        dst.put_u32_le(self.session_ttl_ms);
        dst.put_u32_le(self.ack_timeout_ms);
        dst.put_u32_le(self.drop_cooldown_ms);
        dst.put_u32_le(self.credit_refresh_interval_ms);
    }

    /// Decodes the limits from the source buffer (Little-Endian).
    pub fn decode(src: &mut impl Buf) -> Result<Self, ServerLimitsError> {
        if src.remaining() < Self::ENCODED_SIZE {
            return Err(ServerLimitsError::IncompleteData);
        }
        Ok(Self {
            max_frame_size: src.get_u32_le(),
            max_sessions_per_client: src.get_u32_le(),
            max_addresses_per_session: src.get_u32_le(),
            hot_credit: src.get_u32_le(),
            cold_credit: src.get_u32_le(),
            cell_ttl_ms: src.get_u32_le(),
            session_ttl_ms: src.get_u32_le(),
            ack_timeout_ms: src.get_u32_le(),
            drop_cooldown_ms: src.get_u32_le(),
            credit_refresh_interval_ms: src.get_u32_le(),
        })
    }

    /// Validates limits received from the peer before they are used to size
    /// any resource.
    pub fn validate(&self) -> Result<(), ServerLimitsError> {
        if self.hot_credit == 0 {
            return Err(ServerLimitsError::ZeroHotCredit);
        }
        // 8 = header (4) + CRC (4), L2 §5.1. A frame must carry payload.
        if self.max_frame_size <= 8 {
            return Err(ServerLimitsError::FrameSizeTooSmall(self.max_frame_size));
        }
        if self.ack_timeout_ms == 0 {
            return Err(ServerLimitsError::ZeroAckTimeout);
        }
        if self.credit_refresh_interval_ms == 0 {
            return Err(ServerLimitsError::ZeroCreditRefreshInterval);
        }
        Ok(())
    }    
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_limits() {
        let limits = ServerLimits::default();
        assert_eq!(limits.max_frame_size, 16 * 1024 * 1024);
        assert_eq!(limits.hot_credit, 50);
        assert_eq!(limits.cold_credit, 10);
        assert_eq!(limits.session_ttl_ms, 3_600_000);
        assert_eq!(limits.ack_timeout_ms, 1_000);
        assert_eq!(limits.drop_cooldown_ms, 100);
        assert_eq!(limits.credit_refresh_interval_ms, 15_000);
    }

    #[test]
    fn test_encode_decode_roundtrip() {
        let original = ServerLimits {
            max_frame_size: 8 * 1024 * 1024,
            max_sessions_per_client: 50,
            max_addresses_per_session: 500,
            hot_credit: 100,
            cold_credit: 20,
            cell_ttl_ms: 100,
            session_ttl_ms: 7_200_000,
            ack_timeout_ms: 2_000,
            drop_cooldown_ms: 200,
            credit_refresh_interval_ms: 30_000,
        };

        let mut buf = BytesMut::new();
        original.encode(&mut buf);
        assert_eq!(buf.len(), ServerLimits::ENCODED_SIZE);

        let decoded = ServerLimits::decode(&mut buf.freeze()).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_decode_insufficient_data() {
        let buf = bytes::Bytes::from_static(&[0u8; 16]); // Only 16 bytes, need 40
        let mut src = buf;
        let result = ServerLimits::decode(&mut src);
        assert!(matches!(result, Err(ServerLimitsError::IncompleteData)));
    }
}
