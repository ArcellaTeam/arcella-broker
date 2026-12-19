// arcella-broker/src/protocol/payloads/credit_grant.rs
//
// Copyright (c) 2026 Arcella Team
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE>
// or the MIT license <LICENSE-MIT>, at your option.
// This file may not be copied, modified, or distributed
// except according to those terms.

//! CreditGrant payload (0x02) — Bidirectional
//!
//! Cumulative snapshot of returned credits. Does **not** consume
//! `session_sequence` and does **not** affect the sender's credit window.
//! Used for reconciliation and diagnostics only.
//!
//! # Semantic model
//!
//! CreditGrant is an **idempotent snapshot**, not an event:
//!
//! - The receiver applies it as `applied_returned = max(applied_returned, total_returned)`.
//! - Loss, reordering and duplication of grants do not affect correctness
//!   or throughput.
//! - The sender's credit window is freed only by `Ack`/`Drop`, never by a grant.
//!
//! # Binary Format
//! ```text
//! - credit_type:        u8          // 0 = hot, 1 = cold
//! - total_returned:     u64 LE      // Cumulative counter of returned credits
//! - reference_sequence: u64 LE      // Diagnostic watermark of the sender
//! - address_length:     u16 LE      // Length of the address field
//! - address:            [u8; N]     // Address hint for cooldown/coalescing (may be empty)
//! ```
//!
//! # Invariants
//!
//! - Sender side: `total_returned(hot) <= number of completed frames`,
//!   `total_returned(cold) <= number of released cells`.
//! - Receiver side: `total_returned <= last_sent_sequence` for both types.
//! - Violation of either bound is a protocol error and tears the connection down.
//!
//! # Design notes
//!
//! - An empty `address` means a session-level return snapshot (no per-address
//!   cooldown/coalescing hint).
//! - `reference_sequence` is the sender's diagnostic watermark at the moment
//!   the snapshot was formed; it is informational and is not used to advance
//!   any receiver-side watermark.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use thiserror::Error;

use super::PayloadError;

/// Maximum allowed address length in a CreditGrant payload (1024 bytes).
/// Matches the L3 Message address limit for consistency.
pub const MAX_CREDIT_GRANT_ADDRESS_LEN: usize = 1024;

/// Errors specific to CreditGrant payload parsing/encoding.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CreditGrantPayloadError {
    /// The input buffer is too small to contain the fixed-size header
    /// (1 byte type + 8 bytes total_returned + 8 bytes reference_sequence
    /// + 2 bytes address_length = 19 bytes minimum).
    ///
    /// # Recovery
    /// Treat as a protocol violation — the peer sent a truncated frame.
    #[error("Insufficient data to read CreditGrant header")]
    IncompleteHeader,

    /// The declared address length exceeds the bytes available after the header.
    ///
    /// # Recovery
    /// Treat as a protocol violation — the peer sent a malformed payload.
    #[error("Insufficient data to read address: expected {expected}, available {available}")]
    IncompleteAddress { expected: usize, available: usize },

    /// The address field is longer than [`MAX_CREDIT_GRANT_ADDRESS_LEN`].
    ///
    /// # Recovery
    /// Reject before sequence assignment (L2 §13.3: legal non-fatal rejection).
    #[error("Address too long: {len} bytes (max {max})")]
    AddressTooLong { len: usize, max: usize },
}

/// CreditGrant payload (frame type 0x02).
///
/// Carries a cumulative snapshot of returned credits. It does not consume a
/// `session_sequence`, is never stored in `UnackedBuffer` and is never
/// acknowledged. The receiver applies it with `max(applied_returned, total_returned)`.
///
/// # Thread safety
///
/// The payload is immutable after construction and is `Clone + Send + Sync`,
/// so it can be freely shared between the reader task (which accumulates
/// returns) and the writer task (which publishes the snapshot).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreditGrantPayload {
    /// Type of credit being granted:
    /// - [`CREDIT_TYPE_HOT`](Self::CREDIT_TYPE_HOT) (0): returned `Data` frames (primary Ack/Drop).
    /// - [`CREDIT_TYPE_COLD`](Self::CREDIT_TYPE_COLD) (1): released cold-pool cells.
    pub credit_type: u8,

    /// Cumulative counter: how many credits of this type the sender of the
    /// grant has returned to the peer over the entire session (monotonic).
    ///
    /// - Hot: number of `Data` frames whose primary outcome (Ack or Drop) was
    ///   produced by this side.
    /// - Cold: number of cold-pool cells returned to the free pool.
    ///
    /// The receiver must apply it as `applied_returned = max(applied_returned, total_returned)`;
    /// older or duplicate snapshots are silently ignored.
    pub total_returned: u64,

    /// Diagnostic watermark of the sender at the moment the snapshot was
    /// formed. Informational only — it is not used to advance any
    /// receiver-side watermark and does not participate in the §13.4
    /// contiguity check.
    pub reference_sequence: u64,

    /// Address hint for cooldown/coalescing.
    ///
    /// - Empty [`Bytes`] = session-level snapshot (no per-address hint).
    /// - Non-empty = snapshot scoped to a specific address prefix; the
    ///   receiver may use it for targeted `drop_cooldown` bookkeeping.
    pub address: Bytes,
}

impl CreditGrantPayload {
    /// Credit type constant for hot credits (returned `Data` frames).
    pub const CREDIT_TYPE_HOT: u8 = 0;

    /// Credit type constant for cold credits (released cold-pool cells).
    pub const CREDIT_TYPE_COLD: u8 = 1;

    /// Creates a new CreditGrant payload.
    ///
    /// # Arguments
    /// * `credit_type` — [`CREDIT_TYPE_HOT`](Self::CREDIT_TYPE_HOT) or
    ///   [`CREDIT_TYPE_COLD`](Self::CREDIT_TYPE_COLD).
    /// * `total_returned` — cumulative counter of returned credits.
    /// * `reference_sequence` — sender's diagnostic watermark.
    /// * `address` — address hint (empty [`Bytes`] for session-level grants).
    ///
    /// # Note
    ///
    /// No validation is performed here; call [`validate`](Self::validate)
    /// before encoding or use [`encode`](Self::encode) which combines both.
    pub fn new(
        credit_type: u8,
        total_returned: u64,
        reference_sequence: u64,
        address: Bytes,
    ) -> Self {
        Self {
            credit_type,
            total_returned,
            reference_sequence,
            address,
        }
    }

    /// Creates a hot-credit grant for the given address.
    ///
    /// Convenience constructor equivalent to
    /// `Self::new(CREDIT_TYPE_HOT, total_returned, reference_sequence, address)`.
    pub fn hot(total_returned: u64, reference_sequence: u64, address: Bytes) -> Self {
        Self::new(Self::CREDIT_TYPE_HOT, total_returned, reference_sequence, address)
    }

    /// Creates a cold-credit grant for the given address.
    ///
    /// Convenience constructor equivalent to
    /// `Self::new(CREDIT_TYPE_COLD, total_returned, reference_sequence, address)`.
    pub fn cold(total_returned: u64, reference_sequence: u64, address: Bytes) -> Self {
        Self::new(Self::CREDIT_TYPE_COLD, total_returned, reference_sequence, address)
    }

    /// Pre-flight validation.
    ///
    /// Returns the exact encoded size so the caller can also enforce
    /// `max_frame_size` without committing to a send. This payload does not
    /// consume a `session_sequence`, so validation is not tied to the
    /// §13.3 point-of-no-return — it is still good practice to call this
    /// before building the frame.
    ///
    /// # Errors
    ///
    /// * [`CreditGrantPayloadError::AddressTooLong`] — address exceeds
    ///   [`MAX_CREDIT_GRANT_ADDRESS_LEN`].
    pub fn validate(&self) -> Result<usize, CreditGrantPayloadError> {
        let addr_len = self.address.len();
        if addr_len > MAX_CREDIT_GRANT_ADDRESS_LEN {
            return Err(CreditGrantPayloadError::AddressTooLong {
                len: addr_len,
                max: MAX_CREDIT_GRANT_ADDRESS_LEN,
            });
        }
        // 1 (type) + 8 (total_returned) + 8 (reference_sequence) + 2 (addr_len) + addr_len
        Ok(19 + addr_len)
    } 

    /// Infallible encoding; requires a successful [`validate`](Self::validate) first.
    ///
    /// # Layout (Little-Endian)
    ///
    /// ```text
    /// [credit_type:u8][total_returned:u64][reference_sequence:u64][addr_len:u16][address:u8*]
    /// ```
    pub fn encode_validated(&self) -> Bytes {
        debug_assert!(self.address.len() <= MAX_CREDIT_GRANT_ADDRESS_LEN);

        let addr_len = self.address.len();
        let mut buf = BytesMut::with_capacity(19 + addr_len);
        buf.put_u8(self.credit_type);
        buf.put_u64_le(self.total_returned);
        buf.put_u64_le(self.reference_sequence);
        buf.put_u16_le(addr_len as u16);
        buf.put_slice(&self.address);
        buf.freeze()
    }       

    /// Convenience: [`validate`](Self::validate) + [`encode_validated`](Self::encode_validated).
    pub fn encode(&self) -> Result<Bytes, CreditGrantPayloadError> {
        self.validate()?;
        Ok(self.encode_validated())
    }

    /// Decodes a CreditGrant payload from raw bytes.
    ///
    /// # Errors
    ///
    /// * [`CreditGrantPayloadError::IncompleteHeader`] — fewer than 19 bytes
    ///   available before reading the variable-length address.
    /// * [`CreditGrantPayloadError::IncompleteAddress`] — declared address
    ///   length exceeds the remaining bytes.
    ///
    /// The returned error is wrapped into [`PayloadError::CreditGrant`] by
    /// the caller.
    pub fn decode(buf: &mut impl Buf) -> Result<Self, PayloadError> {
        // Minimum size: 1 (type) + 8 (total_returned) + 8 (reference_sequence) + 2 (addr_len) = 19
        if buf.remaining() < 19 {
            return Err(CreditGrantPayloadError::IncompleteHeader.into());
        }

        let credit_type = buf.get_u8();
        let total_returned = buf.get_u64_le();
        let reference_sequence = buf.get_u64_le();
        let addr_len = buf.get_u16_le() as usize;
																   
        if buf.remaining() < addr_len {
            return Err(CreditGrantPayloadError::IncompleteAddress {
                expected: addr_len,
                available: buf.remaining(),
            }.into());
        }

        let address = buf.copy_to_bytes(addr_len);

        Ok(Self {
            credit_type,
            total_returned,
            reference_sequence,
            address,
        })
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::PayloadError;

    #[test]
    fn test_encode_decode_roundtrip_hot() {
        let original = CreditGrantPayload::hot(
            42,
            100,
            Bytes::from("worker:1:instance"),
        );

        let mut encoded = original.encode().unwrap();
        let decoded = CreditGrantPayload::decode(&mut encoded).unwrap();

        assert_eq!(original, decoded);
        assert_eq!(decoded.credit_type, CreditGrantPayload::CREDIT_TYPE_HOT);
        assert_eq!(decoded.total_returned, 42);
        assert_eq!(decoded.reference_sequence, 100);
    }

    #[test]
    fn test_encode_decode_roundtrip_cold() {
        let original = CreditGrantPayload::cold(
            10,
            50,
            Bytes::from("arcella:core:service"),
        );

        let mut encoded = original.encode().unwrap();
        let decoded = CreditGrantPayload::decode(&mut encoded).unwrap();

        assert_eq!(original, decoded);
        assert_eq!(decoded.credit_type, CreditGrantPayload::CREDIT_TYPE_COLD);
        assert_eq!(decoded.total_returned, 10);
    }

    #[test]
    fn test_encode_decode_empty_address() {
        // Session-level grant with no address hint.
        let original = CreditGrantPayload::hot(100, 200, Bytes::new());

        let mut encoded = original.encode().unwrap();
        let decoded = CreditGrantPayload::decode(&mut encoded).unwrap();

        assert_eq!(original, decoded);
        assert!(decoded.address.is_empty());
    }

    #[test]
    fn test_address_too_long() {
        let long_address = Bytes::from(vec![b'a'; MAX_CREDIT_GRANT_ADDRESS_LEN + 1]);
        let payload = CreditGrantPayload::hot(1, 1, long_address);

        let result = payload.encode();
        assert!(matches!(
            result,
            Err(CreditGrantPayloadError::AddressTooLong { .. })
        ));
    }

    #[test]
    fn test_decode_incomplete_header() {
        // Need at least 19 bytes; supply only 5.
        let mut truncated = Bytes::from(vec![0u8; 5]);
        let result = CreditGrantPayload::decode(&mut truncated);
        assert!(matches!(
            result,
            Err(PayloadError::CreditGrant(CreditGrantPayloadError::IncompleteHeader))
        ));
    }

    #[test]
    fn test_decode_incomplete_address() {
        // Valid header declaring 100 bytes of address but only 10 present.
        let mut buf = BytesMut::with_capacity(30);
        buf.put_u8(0);          // credit_type
        buf.put_u64_le(1);      // total_returned
        buf.put_u64_le(1);      // reference_sequence
        buf.put_u16_le(100);    // address_length = 100
        buf.put_slice(&[0u8; 10]); // only 10 bytes of address

        let result = CreditGrantPayload::decode(&mut buf);
        assert!(matches!(
            result,
            Err(PayloadError::CreditGrant(CreditGrantPayloadError::IncompleteAddress { .. }))
        ));
    }

    #[test]
    fn test_constants() {
        assert_eq!(CreditGrantPayload::CREDIT_TYPE_HOT, 0);
        assert_eq!(CreditGrantPayload::CREDIT_TYPE_COLD, 1);
        assert_eq!(MAX_CREDIT_GRANT_ADDRESS_LEN, 1024);
    }

    #[test]
    fn test_zero_total_returned() {
        // Initial grant right after handshake: total_returned = 0 is legal.
        let payload = CreditGrantPayload::hot(0, 0, Bytes::from("test"));
        let encoded = payload.encode().unwrap();
        let mut buf = encoded.as_ref();
        let decoded = CreditGrantPayload::decode(&mut buf).unwrap();
        assert_eq!(decoded.total_returned, 0);
        assert_eq!(decoded.reference_sequence, 0);
    }

    #[test]
    fn test_max_u64_total_returned() {
        let payload = CreditGrantPayload::hot(u64::MAX, u64::MAX, Bytes::from("test"));
        let encoded = payload.encode().unwrap();
        let mut buf = encoded.as_ref();
        let decoded = CreditGrantPayload::decode(&mut buf).unwrap();
        assert_eq!(decoded.total_returned, u64::MAX);
        assert_eq!(decoded.reference_sequence, u64::MAX);
    }

    #[test]
    fn test_idempotent_application_order() {
        // Two snapshots arrive out of order: older first, newer second.
        // Receiver applies max() — final state equals the newer snapshot.
        let older = CreditGrantPayload::hot(10, 50, Bytes::new());
        let newer = CreditGrantPayload::hot(25, 100, Bytes::new());

        let mut applied: u64 = 0;
        // Out-of-order arrival: older applied first.
        applied = applied.max(older.total_returned);
        assert_eq!(applied, 10);
        // Newer applied second.
        applied = applied.max(newer.total_returned);
        assert_eq!(applied, 25);

        // Reversed arrival order must yield the same final state.
        applied = 0;
        applied = applied.max(newer.total_returned);
        assert_eq!(applied, 25);
        applied = applied.max(older.total_returned);
        assert_eq!(applied, 25); // unchanged — idempotency
    }
}
