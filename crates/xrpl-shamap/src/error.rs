//! Error types for `xrpl-shamap`.

use thiserror::Error;
use xrpl_crypto::{CryptoError, Hash256};

/// Errors produced by SHAMap construction, mutation, serialization, proofing, and syncing.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SHAMapError {
    /// Attempted to insert a key that already exists in the map.
    #[error("duplicate key in SHAMap: {0}")]
    DuplicateKey(Hash256),

    /// Attempted to update or access a key that does not exist in the map.
    #[error("key not found in SHAMap: {0}")]
    KeyNotFound(Hash256),

    /// Attempted to mutate an immutable SHAMap snapshot.
    #[error("cannot mutate immutable SHAMap")]
    Immutable,

    /// Operation is invalid for the current map state or node type.
    #[error("invalid SHAMap state: {0}")]
    InvalidState(&'static str),

    /// Traversal encountered a child branch hash that has not been loaded yet.
    #[error("missing unloaded SHAMap node: {}", hex::encode_upper(.hash))]
    MissingNode {
        /// Hash of the unloaded node.
        hash: [u8; 32],
    },

    /// Radix depth exceeded the maximum depth of 64 nibbles.
    #[error("SHAMap depth exceeded maximum of 64 nibbles")]
    DepthExceeded,

    /// Malformed or out-of-range 33-byte `SHAMapNodeID`.
    #[error("invalid SHAMapNodeID")]
    InvalidNodeId,

    /// Malformed wire-encoded SHAMap node payload.
    #[error("invalid wire node: {0}")]
    InvalidWireNode(String),

    /// Malformed prefixed (`NodeStore`) SHAMap node payload.
    #[error("invalid prefixed node: {0}")]
    InvalidPrefixedNode(String),

    /// Observed node hash did not match the expected hash.
    #[error(
        "node hash mismatch: expected {}, actual {}",
        hex::encode_upper(.expected),
        hex::encode_upper(.actual)
    )]
    HashMismatch {
        /// Expected 32-byte node hash.
        expected: [u8; 32],
        /// Computed 32-byte node hash.
        actual: [u8; 32],
    },

    /// Malformed or incorrectly sized `LedgerHeader` binary encoding.
    #[error("invalid ledger header: expected {expected} bytes, got {actual}")]
    InvalidLedgerHeader {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length.
        actual: usize,
    },

    /// Invalid or forged Merkle proof.
    #[error("invalid Merkle proof: {0}")]
    InvalidProof(String),

    /// Underlying cryptographic error.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}
