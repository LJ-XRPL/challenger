//! Error types for the XRPL binary and JSON codec.

use thiserror::Error;

use crate::types::STType;

/// Errors returned by XRPL binary/JSON serialization, deserialization, and amount arithmetic.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CodecError {
    /// Input buffer ended before a complete value or header could be decoded.
    #[error("unexpected end of input")]
    UnexpectedEof,

    /// Deserialization of a top-level object left unconsumed trailing bytes.
    #[error("trailing bytes after object: {0} bytes remaining")]
    TrailingBytes(usize),

    /// A field ID header failed canonicality or range validation.
    #[error("invalid field id header: type={type_code}, field={field_code}")]
    InvalidFieldHeader {
        /// Decoded or attempted type code.
        type_code: u8,
        /// Decoded or attempted field code.
        field_code: u8,
    },

    /// A decoded `(type_code, field_code)` pair does not correspond to a known `SField`.
    #[error("unknown SField: type={type_code}, field={field_code}")]
    UnknownFieldId {
        /// Serialized type code.
        type_code: u16,
        /// Field code within the type.
        field_code: u16,
    },

    /// A field name was not found in the `SField` registry.
    #[error("unknown SField name: {0}")]
    UnknownFieldName(String),

    /// A non-serialized pseudo-field was passed where a wire-serializable field is required.
    #[error("non-serialized field cannot be encoded on wire: {0}")]
    NonSerializedField(&'static str),

    /// An `STObject` contained two entries for the same `SField`.
    #[error("duplicate field in STObject: {0}")]
    DuplicateField(&'static str),

    /// Fields in a serialized `STObject` were not in strictly ascending canonical order.
    #[error("fields in STObject are not in canonical order")]
    NonCanonicalFieldOrder,

    /// Encountered an object (`0xE1`) or array (`0xF1`) terminator in an illegal position.
    #[error("illegal end-of-object or end-of-array marker")]
    UnexpectedTerminator,

    /// Nested `STObject` or `STArray` ended before its `0xE1`/`0xF1` terminator.
    #[error("missing container terminator")]
    MissingTerminator,

    /// Container nesting exceeded the protocol maximum depth (`10`).
    #[error("maximum STObject nesting depth exceeded")]
    MaxDepthExceeded,

    /// A variable-length prefix byte was `0xFF` or invalid.
    #[error("invalid VL length prefix")]
    InvalidVlLength,

    /// A variable-length payload exceeded `918_744` bytes.
    #[error("VL length {0} exceeds maximum 918744")]
    VlLengthTooLarge(usize),

    /// An `STAmount` failed wire validation or range constraints.
    #[error("invalid STAmount encoding or value: {0}")]
    InvalidAmount(&'static str),

    /// An `STAmount` arithmetic operation overflowed representable bounds.
    #[error("amount overflow")]
    AmountOverflow,

    /// Attempted division by zero in `STAmount` arithmetic.
    #[error("division by zero")]
    DivisionByZero,

    /// Attempted to add, subtract, or compare amounts with incompatible currencies/assets.
    #[error("incomparable amounts (different currency or asset)")]
    IncomparableAmounts,

    /// Invalid currency code string or representation.
    #[error("invalid currency code: {0}")]
    InvalidCurrency(String),

    /// Invalid `STIssue` encoding or currency/issuer combination.
    #[error("invalid issue: {0}")]
    InvalidIssue(&'static str),

    /// Invalid `STPathSet` or `PathStep` encoding or structure.
    #[error("invalid path step or pathset: {0}")]
    InvalidPathSet(&'static str),

    /// Invalid byte length for a fixed-size or constrained-length field.
    #[error("invalid field value length for {field}: expected {expected}, got {actual}")]
    InvalidValueLength {
        /// Name of the field or value kind.
        field: &'static str,
        /// Expected byte length.
        expected: usize,
        /// Actual byte length observed.
        actual: usize,
    },

    /// `STValue` variant does not match the `SField`'s `STType`.
    #[error("type mismatch for field {field}: expected {expected:?}")]
    TypeMismatch {
        /// Name of the `SField`.
        field: &'static str,
        /// Expected serialized type.
        expected: STType,
    },

    /// Required field missing from an `STObject` (e.g., during signing or verification).
    #[error("missing required field: {0}")]
    MissingField(&'static str),

    /// Invalid JSON input or representation during `STObject` <-> JSON conversion.
    #[error("invalid JSON representation: {0}")]
    InvalidJson(String),

    /// Underlying cryptographic error from `xrpl-crypto`.
    #[error(transparent)]
    Crypto(#[from] xrpl_crypto::CryptoError),
}
