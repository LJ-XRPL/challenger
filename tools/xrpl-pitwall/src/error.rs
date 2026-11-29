//! Error types for `xrpl-pitwall`.

use thiserror::Error;

/// Errors produced by Pitwall RPC fetching, state slicing, or reproducer verification.
#[derive(Debug, Error)]
pub enum PitwallError {
    /// I/O error (filesystem or TCP socket).
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// TLS handshake or OpenSSL configuration error.
    #[error("tls error: {0}")]
    Tls(String),
    /// HTTP/JSON-RPC protocol or remote `rippled` error.
    #[error("rpc error: {0}")]
    Rpc(String),
    /// JSON serialization or deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// Hex decoding error.
    #[error("hex error: {0}")]
    Hex(#[from] hex::FromHexError),
    /// XRPL binary codec error.
    #[error("codec error: {0}")]
    Codec(#[from] xrpl_codec::CodecError),
    /// XRPL transaction engine error.
    #[error("tx-engine error: {0}")]
    TxEngine(#[from] xrpl_tx_engine::TxEngineError),
    /// Invalid URL or CLI argument.
    #[error("invalid argument: {0}")]
    InvalidArg(String),
}
