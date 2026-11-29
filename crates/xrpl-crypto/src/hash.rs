//! SHA-512Half hashing, canonical `HashPrefix` domain tags, and `Hash256`.

use core::fmt;
use core::ops::Deref;
use core::str::FromStr;

use ripemd::Ripemd160;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256, Sha512};

use crate::error::CryptoError;

/// Canonical 4-byte big-endian domain separation prefixes used before hashing XRPL objects.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashPrefix {
    /// `TXN\0` — Transaction ID (signed transaction without metadata).
    TransactionId = 0x5458_4E00,
    /// `SND\0` — Transaction SHAMap leaf node with metadata.
    TxNode = 0x534E_4400,
    /// `MLN\0` — Account state SHAMap leaf node.
    LeafNode = 0x4D4C_4E00,
    /// `MIN\0` — SHAMap inner node (v1).
    InnerNode = 0x4D49_4E00,
    /// `INR\0` — SHAMap inner node (v2).
    InnerNodeV2 = 0x494E_5200,
    /// `LWR\0` — Ledger master header hash.
    LedgerMaster = 0x4C57_5200,
    /// `STX\0` — Single-signature transaction signing prefix.
    TxSign = 0x5354_5800,
    /// `SMT\0` — Multi-signature transaction signing prefix.
    TxMultiSign = 0x534D_5400,
    /// `CPT\0` — Single-signature counterparty signing prefix (fixCleanup3_4_0).
    CounterpartyTxSign = 0x4350_5400,
    /// `CPM\0` — Multi-signature counterparty signing prefix (fixCleanup3_4_0).
    CounterpartyTxMultiSign = 0x4350_4D00,
    /// `SPN\0` — Single-signature sponsor signing prefix (fixCleanup3_4_0).
    SponsorTxSign = 0x5350_4E00,
    /// `SPM\0` — Multi-signature sponsor signing prefix (fixCleanup3_4_0).
    SponsorTxMultiSign = 0x5350_4D00,
    /// `BCH\0` — Batch transaction signing prefix.
    Batch = 0x4243_4800,
    /// `VAL\0` — Validation message signing prefix.
    Validation = 0x5641_4C00,
    /// `PRP\0` — Consensus proposal signing prefix.
    Proposal = 0x5052_5000,
    /// `MAN\0` — Validator manifest signing prefix.
    Manifest = 0x4D41_4E00,
    /// `CLM\0` — Payment channel claim signing prefix.
    PaymentChannelClaim = 0x434C_4D00,
}

impl HashPrefix {
    /// Returns the 4-byte big-endian representation of this prefix.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 4] {
        (self as u32).to_be_bytes()
    }

    /// Returns the raw big-endian `u32` constant for this prefix.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Computes `SHA-512(data)[..32]`.
#[must_use]
pub fn sha512_half(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha512::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

/// Computes `SHA-512(chunks[0] || chunks[1] || ...)[..32]`.
#[must_use]
pub fn sha512_half_chunks(chunks: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha512::new();
    for chunk in chunks {
        hasher.update(chunk);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

/// Computes `SHA-512(prefix_be_4b || chunks[0] || ...)[..32]`.
#[must_use]
pub fn sha512_half_prefixed(prefix: HashPrefix, chunks: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha512::new();
    hasher.update(prefix.as_bytes());
    for chunk in chunks {
        hasher.update(chunk);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

/// Computes FIPS 180-4 SHA-256 over `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Computes standard RIPEMD-160 over `data`.
#[must_use]
pub fn ripemd160(data: &[u8]) -> [u8; 20] {
    Ripemd160::digest(data).into()
}

/// Computes `RIPEMD-160(SHA-256(data))`, matching `rippled::RipeshaHasher`.
#[must_use]
pub fn ripesha(data: &[u8]) -> [u8; 20] {
    ripemd160(&sha256(data))
}

/// A 256-bit (32-byte) XRPL hash value (`UInt256`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Hash256(pub [u8; 32]);

impl Hash256 {
    /// The all-zero 256-bit hash.
    pub const ZERO: Self = Self([0u8; 32]);

    /// Wraps a 32-byte array as a `Hash256`.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses a `Hash256` from a byte slice of exact length 32.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        if slice.len() != 32 {
            return Err(CryptoError::InvalidLength {
                expected: 32,
                actual: slice.len(),
            });
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(slice);
        Ok(Self(bytes))
    }

    /// Returns the underlying 32-byte array reference.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Returns `true` if all 32 bytes are zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 32]
    }

    /// Computes `Hash256(sha512_half(data))`.
    #[must_use]
    pub fn sha512_half(data: &[u8]) -> Self {
        Self(sha512_half(data))
    }

    /// Computes `Hash256(sha512_half_chunks(chunks))`.
    #[must_use]
    pub fn sha512_half_chunks(chunks: &[&[u8]]) -> Self {
        Self(sha512_half_chunks(chunks))
    }

    /// Computes `Hash256(sha512_half_prefixed(prefix, chunks))`.
    #[must_use]
    pub fn sha512_half_prefixed(prefix: HashPrefix, chunks: &[&[u8]]) -> Self {
        Self(sha512_half_prefixed(prefix, chunks))
    }
}

impl fmt::Display for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode_upper(self.0))
    }
}

impl fmt::Debug for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash256({self})")
    }
}

impl FromStr for Hash256 {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut out = [0u8; 32];
        if s.len() != 64 {
            // Distinguish invalid hex characters from invalid length where possible.
            if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(CryptoError::InvalidHex);
            }
            return Err(CryptoError::InvalidLength {
                expected: 64,
                actual: s.len(),
            });
        }
        hex::decode_to_slice(s, &mut out).map_err(|_| CryptoError::InvalidHex)?;
        Ok(Self(out))
    }
}

impl AsRef<[u8]> for Hash256 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8; 32]> for Hash256 {
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Deref for Hash256 {
    type Target = [u8; 32];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<[u8; 32]> for Hash256 {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<Hash256> for [u8; 32] {
    fn from(hash: Hash256) -> Self {
        hash.0
    }
}

impl TryFrom<&[u8]> for Hash256 {
    type Error = CryptoError;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        Self::from_slice(slice)
    }
}

impl Serialize for Hash256 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_string())
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for Hash256 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            s.parse().map_err(de::Error::custom)
        } else {
            let bytes = <[u8; 32]>::deserialize(deserializer)?;
            Ok(Self(bytes))
        }
    }
}
