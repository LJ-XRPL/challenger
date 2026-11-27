//! Error types for the XRPL transaction execution engine.

use thiserror::Error;
use xrpl_codec::{CodecError, LedgerEntryType};
use xrpl_crypto::{CryptoError, Hash256};
use xrpl_shamap::SHAMapError;

/// Errors produced by ledger views, keylets, amendments, directories, or transactors.
#[derive(Debug, Error)]
pub enum TxEngineError {
    /// Cryptographic error from `xrpl-crypto`.
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    /// Binary/JSON codec or `STAmount` math error from `xrpl-codec`.
    #[error("codec error: {0}")]
    Codec(#[from] CodecError),

    /// SHAMap tree or ledger header error from `xrpl-shamap`.
    #[error("shamap error: {0}")]
    SHAMap(#[from] SHAMapError),

    /// Ledger object at `key` had an unexpected `LedgerEntryType`.
    #[error("invalid keylet type for {key}: expected {expected:?}, got {actual:?}")]
    LedgerEntryTypeMismatch {
        /// Key of the ledger entry that failed type verification.
        key: Hash256,
        /// Expected ledger entry type from the [`crate::keylet::Keylet`].
        expected: LedgerEntryType,
        /// Actual ledger entry type stored on the SLE.
        actual: LedgerEntryType,
    },

    /// A required field was missing from a ledger entry or transaction.
    #[error("missing required ledger field: {0}")]
    MissingField(&'static str),

    /// Ledger state failed structural integrity checks (e.g., broken directory links).
    #[error("corrupt ledger state: {0}")]
    CorruptLedgerState(String),

    /// An invalid view or sandbox state transition was attempted.
    #[error("invalid view operation: {0}")]
    InvalidViewOperation(&'static str),

    /// Amendment configuration or feature list parsing failed.
    #[error("amendment config error: {0}")]
    AmendmentConfig(String),

    /// Duplicate entry inserted into a directory page.
    #[error("duplicate directory entry: {0}")]
    DuplicateDirectoryEntry(Hash256),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_from_conversions() {
        let e1: TxEngineError = CryptoError::InvalidBase58Checksum.into();
        assert!(matches!(e1, TxEngineError::Crypto(_)));

        let e2: TxEngineError = CodecError::UnexpectedEof.into();
        assert!(matches!(e2, TxEngineError::Codec(_)));

        let e3: TxEngineError = SHAMapError::Immutable.into();
        assert!(matches!(e3, TxEngineError::SHAMap(_)));
    }
}
