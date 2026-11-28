//! Error type for the flat state store.

use std::path::PathBuf;

use crate::util::hex;
use crate::Hash;

/// Errors returned by [`crate::FlatState`].
#[derive(Debug, thiserror::Error)]
pub enum FlatStateError {
    /// An operating-system I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The caller passed something the store cannot accept (unsorted bulk input,
    /// duplicate keys, an empty blob, a non-increasing ledger sequence, ...).
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// On-disk data failed validation (bad magic, CRC mismatch, dangling location,
    /// a root that does not match the journal). The store refuses to continue.
    #[error("corrupt store: {0}")]
    Corrupt(String),

    /// The state root computed for a ledger differs from the `account_hash` in the
    /// ledger header supplied for it. Nothing was committed.
    #[error(
        "state root mismatch at ledger {seq}: header account_hash {}, computed {}",
        hex(.expected),
        hex(.actual)
    )]
    RootMismatch {
        /// Ledger sequence being committed or verified.
        seq: u32,
        /// `account_hash` from the ledger header (or the root stored in the journal).
        expected: Hash,
        /// Root computed by this store.
        actual: Hash,
    },

    /// `create` was pointed at a directory that already holds a store.
    #[error("a flat state store already exists at {0}")]
    AlreadyExists(PathBuf),

    /// `open` was pointed at a directory that holds no store.
    #[error("no flat state store found at {0}")]
    NotFound(PathBuf),

    /// Another `FlatState` (in this or another process) has the directory open.
    #[error("the flat state store at {0} is in use by another instance")]
    Locked(PathBuf),

    /// A hard format limit was exceeded (segment id space, batch larger than a segment, ...).
    #[error("limit exceeded: {0}")]
    Limit(String),
}

impl FlatStateError {
    pub(crate) fn corrupt(msg: impl Into<String>) -> Self {
        Self::Corrupt(msg.into())
    }

    pub(crate) fn invalid(msg: impl Into<String>) -> Self {
        Self::InvalidInput(msg.into())
    }
}
