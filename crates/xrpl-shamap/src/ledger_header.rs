//! Canonical `LedgerHeader` binary layout and `LWR\0` ledger hash calculation.

use serde::{Deserialize, Serialize};
use xrpl_crypto::{sha512_half_prefixed, Hash256, HashPrefix};

use crate::error::SHAMapError;

/// `close_flags` bit indicating consensus close time was not agreed upon
/// (`kSLcfNoConsensusTime` in `rippled`).
pub const LCF_NO_CONSENSUS_TIME: u8 = 0x01;

/// Unhashed raw binary size of a canonical `LedgerHeader` (118 bytes).
pub const LEDGER_HEADER_RAW_LEN: usize = 118;

/// Raw binary size of a `LedgerHeader` with trailing 32-byte `hash` (150 bytes).
pub const LEDGER_HEADER_HASHED_LEN: usize = 150;

/// Prefixed (`LWR\0 || 118B`) binary size of a `LedgerHeader` (122 bytes).
pub const LEDGER_HEADER_PREFIXED_LEN: usize = 122;

/// Canonical XRPL ledger header matching `rippled::LedgerHeader`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LedgerHeader {
    /// Ledger sequence number (genesis = 1).
    pub ledger_seq: u32,
    /// Total existing XRP drops in this ledger.
    pub drops: u64,
    /// Hash of the immediately preceding ledger (`[0; 32]` for genesis).
    pub parent_hash: [u8; 32],
    /// Root hash of the ledger's transaction `SHAMap` (`TransactionWithMeta`).
    pub tx_hash: [u8; 32],
    /// Root hash of the ledger's account state `SHAMap` (`State`).
    pub account_hash: [u8; 32],
    /// Parent ledger close time (Ripple epoch seconds).
    pub parent_close_time: u32,
    /// This ledger's effective close time (Ripple epoch seconds).
    pub close_time: u32,
    /// Close time rounding resolution in seconds (genesis = 10, default = 30).
    pub close_time_resolution: u8,
    /// Close flags (`LCF_NO_CONSENSUS_TIME = 0x01`).
    pub close_flags: u8,
    /// Canonical `LWR\0` hash of this ledger header.
    pub hash: [u8; 32],
    /// Whether this ledger has achieved full validation quorum.
    pub validated: bool,
    /// Whether this ledger has been accepted by consensus.
    pub accepted: bool,
}

impl LedgerHeader {
    /// Returns `true` if validators agreed on close time (`(close_flags & LCF_NO_CONSENSUS_TIME) == 0`).
    #[must_use]
    pub const fn close_agree(&self) -> bool {
        (self.close_flags & LCF_NO_CONSENSUS_TIME) == 0
    }

    /// Returns `self.hash` wrapped as a [`Hash256`].
    #[must_use]
    pub const fn hash256(&self) -> Hash256 {
        Hash256(self.hash)
    }

    /// Recomputes and updates `self.hash` in place using [`compute_ledger_header_hash`].
    pub fn update_hash(&mut self) -> [u8; 32] {
        let h = compute_ledger_header_hash(self);
        self.hash = h;
        h
    }

    /// Encodes the fixed 118-byte big-endian canonical header body.
    #[must_use]
    pub fn encode_raw_body(&self) -> [u8; LEDGER_HEADER_RAW_LEN] {
        let mut out = [0u8; LEDGER_HEADER_RAW_LEN];
        out[0..4].copy_from_slice(&self.ledger_seq.to_be_bytes());
        out[4..12].copy_from_slice(&self.drops.to_be_bytes());
        out[12..44].copy_from_slice(&self.parent_hash);
        out[44..76].copy_from_slice(&self.tx_hash);
        out[76..108].copy_from_slice(&self.account_hash);
        out[108..112].copy_from_slice(&self.parent_close_time.to_be_bytes());
        out[112..116].copy_from_slice(&self.close_time.to_be_bytes());
        out[116] = self.close_time_resolution;
        out[117] = self.close_flags;
        out
    }

    /// Encodes the header to raw big-endian bytes (`118` bytes, or `150` bytes if `include_hash` is `true`).
    #[must_use]
    pub fn encode_raw(&self, include_hash: bool) -> Vec<u8> {
        let body = self.encode_raw_body();
        if include_hash {
            let mut out = Vec::with_capacity(LEDGER_HEADER_HASHED_LEN);
            out.extend_from_slice(&body);
            out.extend_from_slice(&self.hash);
            out
        } else {
            body.to_vec()
        }
    }

    /// Decodes a raw big-endian `LedgerHeader` (`118` bytes when `has_hash == false`,
    /// or `150` bytes when `has_hash == true`).
    ///
    /// When `has_hash == false`, `hash` is automatically computed via [`compute_ledger_header_hash`].
    pub fn decode_raw(bytes: &[u8], has_hash: bool) -> Result<Self, SHAMapError> {
        let expected = if has_hash {
            LEDGER_HEADER_HASHED_LEN
        } else {
            LEDGER_HEADER_RAW_LEN
        };
        if bytes.len() != expected {
            return Err(SHAMapError::InvalidLedgerHeader {
                expected,
                actual: bytes.len(),
            });
        }

        let ledger_seq = u32::from_be_bytes(bytes[0..4].try_into().expect("4-byte slice"));
        let drops = u64::from_be_bytes(bytes[4..12].try_into().expect("8-byte slice"));
        let mut parent_hash = [0u8; 32];
        parent_hash.copy_from_slice(&bytes[12..44]);
        let mut tx_hash = [0u8; 32];
        tx_hash.copy_from_slice(&bytes[44..76]);
        let mut account_hash = [0u8; 32];
        account_hash.copy_from_slice(&bytes[76..108]);
        let parent_close_time =
            u32::from_be_bytes(bytes[108..112].try_into().expect("4-byte slice"));
        let close_time = u32::from_be_bytes(bytes[112..116].try_into().expect("4-byte slice"));
        let close_time_resolution = bytes[116];
        let close_flags = bytes[117];

        let mut header = Self {
            ledger_seq,
            drops,
            parent_hash,
            tx_hash,
            account_hash,
            parent_close_time,
            close_time,
            close_time_resolution,
            close_flags,
            hash: [0u8; 32],
            validated: false,
            accepted: false,
        };

        let computed = compute_ledger_header_hash(&header);
        if has_hash {
            header.hash.copy_from_slice(&bytes[118..150]);
            if header.hash != computed {
                return Err(SHAMapError::HashMismatch {
                    expected: header.hash,
                    actual: computed,
                });
            }
        } else {
            header.hash = computed;
        }

        Ok(header)
    }

    /// Encodes `LWR\0 || 118B` (122 bytes total) as stored under `hotLEDGER` in `NodeStore`.
    #[must_use]
    pub fn encode_prefixed(&self) -> [u8; LEDGER_HEADER_PREFIXED_LEN] {
        let mut out = [0u8; LEDGER_HEADER_PREFIXED_LEN];
        out[0..4].copy_from_slice(&HashPrefix::LedgerMaster.as_bytes());
        out[4..].copy_from_slice(&self.encode_raw_body());
        out
    }

    /// Decodes a `LWR\0`-prefixed ledger header (`122` bytes when `has_hash == false`,
    /// or `154` bytes when `has_hash == true`).
    pub fn decode_prefixed(bytes: &[u8], has_hash: bool) -> Result<Self, SHAMapError> {
        let expected = 4 + if has_hash {
            LEDGER_HEADER_HASHED_LEN
        } else {
            LEDGER_HEADER_RAW_LEN
        };
        if bytes.len() != expected {
            return Err(SHAMapError::InvalidLedgerHeader {
                expected,
                actual: bytes.len(),
            });
        }
        if bytes[..4] != HashPrefix::LedgerMaster.as_bytes() {
            return Err(SHAMapError::InvalidPrefixedNode(
                "missing LWR\\0 prefix on ledger header".to_owned(),
            ));
        }
        Self::decode_raw(&bytes[4..], has_hash)
    }
}

/// Computes the canonical XRPL `LWR\0` ledger header hash over the 122-byte
/// `LWR\0 || 118B` big-endian representation.
#[must_use]
pub fn compute_ledger_header_hash(header: &LedgerHeader) -> [u8; 32] {
    let body = header.encode_raw_body();
    sha512_half_prefixed(HashPrefix::LedgerMaster, &[&body])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ledger_header_genesis_and_prefixed_roundtrip() {
        let mut header = LedgerHeader {
            ledger_seq: 1,
            drops: 100_000_000_000_000_000,
            parent_hash: [0u8; 32],
            tx_hash: [0u8; 32],
            account_hash: [0u8; 32],
            parent_close_time: 0,
            close_time: 0,
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            validated: false,
            accepted: false,
        };
        let hash = header.update_hash();
        assert_eq!(
            hex::encode_upper(hash),
            "A6E882A1DCE662A38B1CC195D28B23B5BE3838C14E4EC1A8A05260FFFCFB911E"
        );
        assert!(header.close_agree());

        let raw = header.encode_raw(false);
        assert_eq!(raw.len(), 118);
        assert_eq!(LedgerHeader::decode_raw(&raw, false).unwrap(), header);

        let raw_hashed = header.encode_raw(true);
        assert_eq!(raw_hashed.len(), 150);
        assert_eq!(LedgerHeader::decode_raw(&raw_hashed, true).unwrap(), header);

        let prefixed = header.encode_prefixed();
        assert_eq!(prefixed.len(), 122);
        assert_eq!(
            LedgerHeader::decode_prefixed(&prefixed, false).unwrap(),
            header
        );
    }

    #[test]
    fn test_ledger_header_non_consensus_close_flag() {
        let header = LedgerHeader {
            ledger_seq: 32570,
            drops: 99_999_999_999_999_990,
            parent_hash: [0x11; 32],
            tx_hash: [0x22; 32],
            account_hash: [0x33; 32],
            parent_close_time: 400_000_000,
            close_time: 400_000_010,
            close_time_resolution: 10,
            close_flags: LCF_NO_CONSENSUS_TIME,
            hash: [0u8; 32],
            validated: false,
            accepted: false,
        };
        assert!(!header.close_agree());
        assert_eq!(
            hex::encode_upper(compute_ledger_header_hash(&header)),
            "450A9DD0838D89B2B5A94EA96700E48BC24E6CDAF21AAED91DB0AFBE73E9A2D5"
        );
    }
}
