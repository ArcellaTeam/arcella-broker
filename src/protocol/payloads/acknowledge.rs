// arcella-broker/src/protocol/payloads/auth_response.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

//! Acknowledge payload (0x03) — Bidirectional
//!
//! Format:
//! ```text
//! - mode_and_count: u16 (LE)
//!     - bits 15-12: mode (4 бита)
//!     - bits 11-0: block_count (12 бит, max = 4095)
//! - [mode-specific payload]
//! ```
//!
//! ## Modes
//!
//! | Code | Mode | block_count | Payload |
//! |------|------|-------------|---------|
//! | 0x0 | Single | ignored (= 0) | `session_sequence`: u64 |
//! | 0x1 | Cumulative | ignored (= 0) | `cumulative_sequence`: u64 |
//! | 0x2 | Block | ≥ 1 | blocks: `[AckBlock; block_count]` |
//! | 0x3 | Cumulative + Block | ≥ 1 | cumulative_sequence: u64 + blocks: `[AckBlock; block_count]` |

use bytes::{Buf, BufMut, Bytes, BytesMut};
use thiserror::Error;

use super::PayloadError;

/// Acknowledgment mode
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AckMode {
    /// Single frame acknowledgment
    Single = 0x0,
    /// Cumulative acknowledgment (all frames ≤ sequence)
    Cumulative = 0x1,
    /// Block-based acknowledgment (ranges)
    Block = 0x2,
    /// Cumulative + additional blocks
    CumulativeAndBlock = 0x3,
}

impl AckMode {
    /// Convert from u8, returns None for unknown modes (0x4-0xF)
    #[inline]
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x0 => Some(Self::Single),
            0x1 => Some(Self::Cumulative),
            0x2 => Some(Self::Block),
            0x3 => Some(Self::CumulativeAndBlock),
            _ => None,
        }
    }
}

/// Acknowledgment block representing a range [start, start + count - 1]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckBlock {
    /// Start of the acknowledged range
    pub start: u64,
    /// Number of consecutive frames acknowledged
    pub count: u32,
}

impl AckBlock {
    /// Creates a new acknowledgment block
    #[inline]
    pub fn new(start: u64, count: u32) -> Self {
        Self { start, count }
    }

    /// Returns the end of the range (inclusive)
    #[inline]
    pub fn end(&self) -> u64 {
        self.start + self.count as u64 - 1
    }
}

/// Acknowledge payload (0x03)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcknowledgePayload {
    /// Single frame acknowledgment
    Single {
        /// Sequence number of the acknowledged frame
        sequence: u64,
    },
    /// Cumulative acknowledgment: all frames with sequence ≤ cumulative_sequence
    Cumulative {
        /// All frames with sequence ≤ this value are acknowledged
        cumulative_sequence: u64,
    },
    /// Block-based acknowledgment (TODO: Stage 10)
    Block {
        /// Acknowledged ranges
        blocks: Vec<AckBlock>,
    },
    /// Cumulative + additional blocks (TODO: Stage 10)
    CumulativeAndBlock {
        /// All frames with sequence ≤ this value are acknowledged
        cumulative_sequence: u64,
        /// Additional acknowledged ranges
        blocks: Vec<AckBlock>,
    },
}

/// Errors specific to Acknowledge payload parsing
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AcknowledgePayloadError {
    #[error("Insufficient data to read Acknowledge header (expected 2 bytes)")]
    IncompleteHeader,

    #[error("Insufficient data to read Acknowledge payload: expected {expected}, available {available}")]
    IncompletePayload { expected: usize, available: usize },

    #[error("Unknown acknowledgment mode: 0x{0:x}")]
    UnknownMode(u8),

    #[error("Block count must be ≥ 1 for Block/CumulativeAndBlock modes, got {0}")]
    InvalidBlockCount(u16),

    #[error("Block count {0} exceeds maximum (4095)")]
    BlockCountTooLarge(u16),

    #[error("Block count must be 0 for Single/Cumulative modes, got {0}")]
    InvalidBlockCountForMode(u16),

    #[error("Block count {count} requires {required} bytes, but only {available} available")]
    InsufficientBlocks {
        count: u16,
        required: usize,
        available: usize,
    },

    #[error("Block {index} has count = 0")]
    ZeroCountBlock { index: usize },

    #[error("Blocks must be sorted by start: block {index} start {start} <= previous end {prev_end}")]
    UnsortedBlocks {
        index: usize,
        start: u64,
        prev_end: u64,
    },

    #[error("Blocks overlap: block {index} start {start} <= cumulative_sequence {cumulative}")]
    BlockOverlapsCumulative {
        index: usize,
        start: u64,
        cumulative: u64,
    },
}

impl AcknowledgePayload {
    /// Wire size of a Single or Cumulative acknowledgment (2 + 8 bytes)
    pub const SINGLE_SIZE: usize = 10;

    /// Wire size of one AckBlock (8 + 4 = 12 bytes)
    pub const BLOCK_SIZE: usize = 12;

    /// Maximum number of blocks (2^12 - 1 = 4095)
    pub const MAX_BLOCK_COUNT: u16 = 4095;

    /// Creates a Single acknowledgment
    #[inline]
    pub fn single(sequence: u64) -> Self {
        Self::Single { sequence }
    }

    /// Creates a Cumulative acknowledgment
    #[inline]
    pub fn cumulative(cumulative_sequence: u64) -> Self {
        Self::Cumulative {
            cumulative_sequence,
        }
    }

    /// Returns the mode of this acknowledgment
    pub fn mode(&self) -> AckMode {
        match self {
            Self::Single { .. } => AckMode::Single,
            Self::Cumulative { .. } => AckMode::Cumulative,
            Self::Block { .. } => AckMode::Block,
            Self::CumulativeAndBlock { .. } => AckMode::CumulativeAndBlock,
        }
    }

    /// Encodes the payload into bytes
    pub fn encode(&self) -> Bytes {
        match self {
            Self::Single { sequence } => {
                let mut buf = BytesMut::with_capacity(Self::SINGLE_SIZE);
                // mode = 0x0, block_count = 0
                buf.put_u16_le(0x0000);
                buf.put_u64_le(*sequence);
                buf.freeze()
            }
            Self::Cumulative {
                cumulative_sequence,
            } => {
                let mut buf = BytesMut::with_capacity(Self::SINGLE_SIZE);
                // mode = 0x1, block_count = 0
                buf.put_u16_le(0x1000);
                buf.put_u64_le(*cumulative_sequence);
                buf.freeze()
            }
            Self::Block { blocks: _ } => {
                // TODO: Stage 10
                unimplemented!("Block mode not yet implemented");
            }
            Self::CumulativeAndBlock {
                cumulative_sequence: _,
                blocks: _,
            } => {
                // TODO: Stage 10
                unimplemented!("CumulativeAndBlock mode not yet implemented");
            }
        }
    }

    /// Decodes the payload from bytes
    pub fn decode(buf: &mut impl Buf) -> Result<Self, PayloadError> {
        if buf.remaining() < 2 {
            return Err(AcknowledgePayloadError::IncompleteHeader.into());
        }

        let mode_and_count = buf.get_u16_le();
        let mode_bits = ((mode_and_count >> 12) & 0xF) as u8;
        let block_count = mode_and_count & 0xFFF;

        let mode = AckMode::from_u8(mode_bits)
            .ok_or(AcknowledgePayloadError::UnknownMode(mode_bits))?;

        match mode {
            AckMode::Single => {
                if block_count != 0 {
                    return Err(AcknowledgePayloadError::InvalidBlockCountForMode(
                        block_count,
                    ).into());
                }
                if buf.remaining() < 8 {
                    return Err(AcknowledgePayloadError::IncompletePayload {
                        expected: 8,
                        available: buf.remaining(),
                    }.into());
                }
                let sequence = buf.get_u64_le();
                Ok(Self::Single { sequence })
            }
            AckMode::Cumulative => {
                if block_count != 0 {
                    return Err(AcknowledgePayloadError::InvalidBlockCountForMode(
                        block_count,
                    ).into());
                }
                if buf.remaining() < 8 {
                    return Err(AcknowledgePayloadError::IncompletePayload {
                        expected: 8,
                        available: buf.remaining(),
                    }.into());
                }
                let cumulative_sequence = buf.get_u64_le();
                Ok(Self::Cumulative {
                    cumulative_sequence,
                })
            }
            AckMode::Block => {
                // TODO: Stage 10
                unimplemented!("Block mode not yet implemented");
            }
            AckMode::CumulativeAndBlock => {
                // TODO: Stage 10
                unimplemented!("CumulativeAndBlock mode not yet implemented");
            }
        }
    }

    /// Returns the size in bytes when encoded
    pub fn encoded_size(&self) -> usize {
        match self {
            Self::Single { .. } | Self::Cumulative { .. } => Self::SINGLE_SIZE,
            Self::Block { blocks } => 2 + blocks.len() * Self::BLOCK_SIZE,
            Self::CumulativeAndBlock { blocks, .. } => 2 + 8 + blocks.len() * Self::BLOCK_SIZE,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_single_roundtrip() {
        let original = AcknowledgePayload::single(12345);
        let encoded = original.encode();
        assert_eq!(encoded.len(), AcknowledgePayload::SINGLE_SIZE);

        let mut buf = encoded;
        let decoded = AcknowledgePayload::decode(&mut buf).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_cumulative_roundtrip() {
        let original = AcknowledgePayload::cumulative(99999);
        let encoded = original.encode();
        assert_eq!(encoded.len(), AcknowledgePayload::SINGLE_SIZE);

        let mut buf = encoded;
        let decoded = AcknowledgePayload::decode(&mut buf).unwrap();
        assert_eq!(original, decoded);
    }

    #[test]
    fn test_mode_extraction() {
        assert_eq!(
            AcknowledgePayload::single(1).mode(),
            AckMode::Single
        );
        assert_eq!(
            AcknowledgePayload::cumulative(1).mode(),
            AckMode::Cumulative
        );
    }

    #[test]
    fn test_decode_insufficient_header() {
        let buf = bytes::Bytes::from_static(&[0x00]); // Only 1 byte, need 2
        let mut src = buf;
        let result = AcknowledgePayload::decode(&mut src);
        assert!(matches!(
            result,
            Err(PayloadError::Acknowledge(AcknowledgePayloadError::IncompleteHeader))
        ));
    }

    #[test]
    fn test_decode_insufficient_payload_single() {
        let mut buf = BytesMut::new();
        buf.put_u16_le(0x0000); // Single mode
        buf.put_u32_le(123); // Only 4 bytes, need 8

        let mut src = buf.freeze();
        let result = AcknowledgePayload::decode(&mut src);
        assert!(matches!(
            result,
            Err(PayloadError::Acknowledge(AcknowledgePayloadError::IncompletePayload { .. }))
        ));
    }

    #[test]
    fn test_decode_invalid_block_count_for_single() {
        let mut buf = BytesMut::new();
        buf.put_u16_le(0x0001); // Single mode with block_count = 1
        buf.put_u64_le(123);

        let mut src = buf.freeze();
        let result = AcknowledgePayload::decode(&mut src);
        assert!(matches!(
            result,
            Err(PayloadError::Acknowledge(AcknowledgePayloadError::InvalidBlockCountForMode(1)))
        ));
    }

    #[test]
    fn test_decode_unknown_mode() {
        let mut buf = BytesMut::new();
        buf.put_u16_le(0x5000); // Mode 0x5 (unknown)
        buf.put_u64_le(123);

        let mut src = buf.freeze();
        let result = AcknowledgePayload::decode(&mut src);
        assert!(matches!(
            result,
            Err(PayloadError::Acknowledge(AcknowledgePayloadError::UnknownMode(0x5)))
        ));
    }

    #[test]
    fn test_encoded_size() {
        assert_eq!(AcknowledgePayload::single(1).encoded_size(), 10);
        assert_eq!(AcknowledgePayload::cumulative(1).encoded_size(), 10);
    }
}