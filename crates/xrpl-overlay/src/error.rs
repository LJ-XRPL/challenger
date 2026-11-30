//! Unified error types for `xrpl-overlay`.

use thiserror::Error;
use xrpl_codec::CodecError;
use xrpl_crypto::{CryptoError, NodePublicKey};
use xrpl_shamap::SHAMapError;

/// Errors returned by XRPL overlay framing, Protobuf codecs, handshakes, and peer management.
#[derive(Debug, Error)]
pub enum OverlayError {
    /// Underlying TCP/stream I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Cryptographic key, digest, or signature error.
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    /// Binary codec serialization or deserialization error.
    #[error("codec error: {0}")]
    Codec(#[from] CodecError),

    /// SHAMap or LedgerHeader synchronization error.
    #[error("SHAMap error: {0}")]
    SHAMap(#[from] SHAMapError),

    /// Invalid wire framing header or unexpected frame boundary.
    #[error("framing error: {0}")]
    Framing(String),

    /// Message payload exceeds protocol size limits.
    #[error("payload too large: {size} bytes (max {max})")]
    PayloadTooLarge {
        /// Declared or actual byte size.
        size: usize,
        /// Maximum permitted size.
        max: usize,
    },

    /// Compressed wire frame received when compression is not negotiated/enabled.
    #[error("unsupported compressed frame")]
    UnsupportedCompression,

    /// Protobuf wire decoding or required-field validation failure.
    #[error("protobuf error: {0}")]
    Protobuf(String),

    /// Strict RFC 4648 Base64 decoding failure.
    #[error("base64 error: {0}")]
    Base64(String),

    /// HTTP/1.1 Upgrade handshake or authentication failure.
    #[error("handshake error: {0}")]
    Handshake(String),

    /// TLS transport, certificate, or session-cookie derivation failure.
    #[error("TLS error: {0}")]
    Tls(String),

    /// Peer presented our own node public key.
    #[error("self-connection rejected")]
    SelfConnection,

    /// A connection to this peer public key is already active.
    #[error("duplicate peer connection: {0}")]
    DuplicatePeer(NodePublicKey),

    /// Referenced peer ID is not registered in the overlay manager.
    #[error("peer {0} not found")]
    PeerNotFound(u64),

    /// Overlay manager has reached its configured `max_peers` limit.
    #[error("maximum peer limit reached ({0})")]
    MaxPeersReached(usize),

    /// Internal peer write or event channel is closed.
    #[error("channel closed")]
    ChannelClosed,

    /// Peer outbound write queue is full (non-blocking send rejected).
    #[error("peer write queue full")]
    WriteQueueFull,

    /// Operation timed out.
    #[error("operation timed out: {0}")]
    Timeout(&'static str),

    /// Invalid ledger or protocol request/reply semantics.
    #[error("invalid protocol request: {0}")]
    InvalidRequest(String),
}
