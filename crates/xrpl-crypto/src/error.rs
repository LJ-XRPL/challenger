//! Error types for `xrpl-crypto`.

use thiserror::Error;

/// Errors returned by cryptographic, encoding, and key-derivation operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    /// Byte slice or string did not have the expected length.
    #[error("invalid length: expected {expected}, got {actual}")]
    InvalidLength {
        /// Expected length in bytes or characters.
        expected: usize,
        /// Actual length observed.
        actual: usize,
    },

    /// Input string was not valid hexadecimal.
    #[error("invalid hex string")]
    InvalidHex,

    /// Input string contained a character outside the XRPL Base58 alphabet.
    #[error("invalid Base58 character")]
    InvalidBase58Char,

    /// Base58Check 4-byte double-SHA256 checksum verification failed.
    #[error("invalid Base58 checksum")]
    InvalidBase58Checksum,

    /// Decoded Base58Check token carried an unexpected version prefix byte.
    #[error("invalid Base58 token prefix: expected 0x{expected:02X}, got 0x{actual:02X}")]
    InvalidTokenPrefix {
        /// Expected version prefix byte.
        expected: u8,
        /// Actual version prefix byte found in the token.
        actual: u8,
    },

    /// Input was empty or shorter than the minimum allowed length.
    #[error("input too small")]
    InputTooSmall,

    /// Input exceeded the maximum bounded length.
    #[error("input too large")]
    InputTooLarge,

    /// Key type prefix or tag was unrecognized.
    #[error("invalid key type")]
    InvalidKeyType,

    /// Public key bytes failed prefix or curve validation.
    #[error("invalid public key")]
    InvalidPublicKey,

    /// Secret key bytes were out of range or failed curve validation.
    #[error("invalid secret key")]
    InvalidSecretKey,

    /// Signature bytes were malformed or non-canonical.
    #[error("invalid signature")]
    InvalidSignature,

    /// Deterministic key derivation exhausted attempts or produced an invalid scalar.
    #[error("key derivation failed")]
    KeyDerivationFailed,

    /// Requested operation is not supported for the given key type or parameters.
    #[error("unsupported operation: {0}")]
    UnsupportedOperation(&'static str),
}
