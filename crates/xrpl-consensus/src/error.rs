//! Error types for the `xrpl-consensus` crate.

use thiserror::Error;
use xrpl_codec::CodecError;
use xrpl_crypto::CryptoError;
use xrpl_shamap::SHAMapError;

use crate::adaptor::ConsensusPhase;

/// Errors produced by XRPL consensus state transitions, validation, and serialization.
#[derive(Debug, Error)]
pub enum ConsensusError {
    /// Underlying cryptographic operation failed.
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    /// Underlying binary codec operation failed.
    #[error("codec error: {0}")]
    Codec(#[from] CodecError),

    /// Underlying SHAMap operation failed.
    #[error("shamap error: {0}")]
    SHAMap(#[from] SHAMapError),

    /// Proposal is malformed, unsigned, or failed signature/identity verification.
    #[error("invalid proposal: {0}")]
    InvalidProposal(String),

    /// Validation is malformed, missing required fields, or failed signature verification.
    #[error("invalid validation: {0}")]
    InvalidValidation(String),

    /// Message came from a validator not present in the configured UNL.
    #[error("untrusted validator: {}", hex::encode_upper(.0))]
    UntrustedValidator([u8; 20]),

    /// Operation is invalid in the current consensus phase.
    #[error("invalid consensus phase: expected {expected}, actual {actual}")]
    InvalidPhase {
        /// Human-readable description of expected phase(s).
        expected: &'static str,
        /// Actual phase at the time of the call.
        actual: ConsensusPhase,
    },

    /// Transaction set is malformed or inconsistent.
    #[error("invalid transaction set: {0}")]
    InvalidTxSet(String),

    /// Close time or resolution is invalid.
    #[error("invalid close time: {0}")]
    InvalidCloseTime(String),

    /// Ledger header or ancestry invariant failed.
    #[error("invalid ledger: {0}")]
    InvalidLedger(String),

    /// Downstream `LedgerExecutor` failed to close the ledger.
    #[error("ledger execution failed: {0}")]
    ExecutionFailed(String),
}
