//! XRPL peer-to-peer overlay protocol (`crates/xrpl-overlay`).
//!
//! Provides 6-byte big-endian overlay packet framing, pure-Rust Protobuf wire encoding
//! and decoding (zero `protoc` dependency), HTTP/1.1 `Upgrade: XRPL/2.2` / `XRPL/2.3`
//! handshakes with `Session-Signature` authentication, and an async Tokio
//! [`OverlayManager`] for multi-peer broadcasts and ledger synchronization.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod error;
pub mod framing;
pub mod handshake;
pub mod manager;
pub mod messages;
pub mod peer;
pub mod wire;

pub use error::OverlayError;
pub use framing::{
    encode_frame, try_decode_frame, try_decode_header, FrameHeader, MessageType,
    COMPRESSED_HEADER_LEN, HEADER_LEN, MAX_MESSAGE_SIZE, MAX_PING_MESSAGE_SIZE,
    MAX_UNCOMPRESSED_PAYLOAD_LEN,
};
pub use handshake::{
    decode_base64, derive_tcp_session_cookie, encode_base64, make_shared_value_from_tls_finished,
    negotiate_protocol_version, parse_ledger_hash_header, parse_upgrade_versions,
    perform_inbound_handshake, perform_outbound_handshake, ripple_epoch_now, sign_session_cookie,
    verify_session_cookie, write_service_unavailable, HandshakeConfig, HandshakeOutcome,
    PeerHandshakeInfo, ProtocolVersion, DEFAULT_MAX_CLOCK_SKEW_SECS, DEFAULT_MAX_HEADER_BYTES,
    RIPPLE_EPOCH_UNIX_OFFSET,
};
pub use manager::{OverlayConfig, OverlayHandle, OverlayManager};
pub use messages::{
    DecodedBaseLedger, NodeEvent, NodeStatus, ObjectType, PeerMessage, PingType, ProtoMessage,
    TMCluster, TMClusterNode, TMEndpointV2, TMEndpoints, TMGetLedger, TMGetObjectByHash,
    TMHaveTransactionSet, TMHaveTransactions, TMIndexedObject, TMLedgerData, TMLedgerInfoType,
    TMLedgerMapType, TMLedgerNode, TMLedgerType, TMLoadSource, TMManifest, TMManifests, TMPing,
    TMProofPathRequest, TMProofPathResponse, TMProposeSet, TMQueryType, TMReplayDeltaRequest,
    TMReplayDeltaResponse, TMReplyError, TMSquelch, TMStatusChange, TMTransaction, TMTransactions,
    TMValidation, TMValidatorListCollection, TransactionStatus, TxSetStatus, ValidatorBlobInfo,
    HARD_MAX_REPLY_NODES, MAX_QUERY_DEPTH, SOFT_MAX_REPLY_NODES,
};
pub use peer::{OverlayEvent, PeerDirection, PeerId, PeerInfo, PeerState, TrackingState};
pub use wire::{ProtoReader, ProtoWriter, WireType};
