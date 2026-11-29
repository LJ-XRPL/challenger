//! Error types for `xrpl-nodestore`.

use thiserror::Error;
use xrpl_shamap::SHAMapError;

use crate::object::NodeObjectType;

/// Errors produced by `NodeObject` encoding/decoding, `NodeStore` backends,
/// and closed-ledger snapshot persistence.
#[derive(Debug, Error)]
pub enum NodeStoreError {
    /// Encountered an out-of-range `NodeObjectType` discriminant byte (`> 4`).
    #[error("invalid NodeObjectType byte: {0}")]
    InvalidObjectType(u8),

    /// Malformed 9-byte prefixed `NodeObject` blob (e.g., truncated header or empty payload).
    #[error("invalid NodeObject blob: {0}")]
    InvalidBlob(String),

    /// Invalid `NodeObject` or ledger snapshot state/invariant violation.
    #[error("invalid NodeObject payload: {0}")]
    InvalidObject(String),

    /// Fetched `NodeObject` had a different `NodeObjectType` than expected by the caller.
    #[error("unexpected NodeObjectType: expected {expected}, got {actual:?}")]
    UnexpectedObjectType {
        /// Human-readable description of expected type(s).
        expected: &'static str,
        /// Actual type present on the fetched object.
        actual: NodeObjectType,
    },

    /// Required node object was not found in the `NodeStore`.
    #[error("missing node object: {}", hex::encode_upper(.hash))]
    MissingNode {
        /// 32-byte key of the missing node object.
        hash: [u8; 32],
    },

    /// On-disk record failed checksum, header, key, length, or blob validation.
    #[error("corrupt nodestore record: {0}")]
    DataCorrupt(String),

    /// Underlying filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Underlying `SHAMap` or `LedgerHeader` error.
    #[error(transparent)]
    SHAMap(#[from] SHAMapError),

    /// Internal synchronization primitive was poisoned by a panicking thread.
    #[error("internal lock poisoned")]
    LockPoisoned,
}

pub(crate) fn lock<T>(res: std::sync::LockResult<T>) -> Result<T, NodeStoreError> {
    res.map_err(|_| NodeStoreError::LockPoisoned)
}
