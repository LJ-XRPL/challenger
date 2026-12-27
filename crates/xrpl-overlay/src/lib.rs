#![doc = include_str!("../README.md")]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod error;
pub mod framing;
pub mod handshake;
pub mod http;
pub mod manager;
pub mod messages;
pub mod peer;
#[cfg(feature = "pq")]
pub mod pq_tls;
pub mod tls;
pub mod wire;

pub use error::OverlayError;
pub use framing::{
    encode_frame, max_payload_len, try_decode_frame, try_decode_header, FrameHeader, MessageType,
    COMPRESSED_HEADER_LEN, HEADER_LEN, MAX_MESSAGE_SIZE, MAX_PING_MESSAGE_SIZE,
    MAX_UNCOMPRESSED_PAYLOAD_LEN,
};
pub use handshake::{
    decode_base64, derive_tcp_session_cookie, derive_txrr2_key, encode_base64,
    make_shared_value_from_tls_finished, negotiate_protocol_version, parse_ledger_hash_header,
    parse_protocol_ctl_txrr2, parse_upgrade_versions, perform_inbound_handshake,
    perform_outbound_handshake, ripple_epoch_now, short_tx_id, sign_session_cookie, siphash_2_4,
    verify_session_cookie, write_service_unavailable, HandshakeConfig, HandshakeOutcome,
    PeerHandshakeInfo, ProtocolVersion, DEFAULT_MAX_CLOCK_SKEW_SECS, DEFAULT_MAX_HEADER_BYTES,
    RIPPLE_EPOCH_UNIX_OFFSET,
};
pub use manager::{
    CrawlServerInfo, OverlayConfig, OverlayHandle, OverlayManager, DEFAULT_TX_RELAY_FANOUT,
};
pub use messages::{
    DecodedBaseLedger, NodeEvent, NodeStatus, ObjectType, PeerMessage, PingType, ProtoMessage,
    TMCluster, TMClusterNode, TMEndpointV2, TMEndpoints, TMGetLedger, TMGetObjectByHash,
    TMGetShortTxs, TMHaveShortTxs, TMHaveTransactionSet, TMHaveTransactions, TMIndexedObject,
    TMLedgerData, TMLedgerInfoType, TMLedgerMapType, TMLedgerNode, TMLedgerType, TMLoadSource,
    TMManifest, TMManifests, TMPing, TMProofPathRequest, TMProofPathResponse, TMProposeSet,
    TMQueryType, TMReplayDeltaRequest, TMReplayDeltaResponse, TMReplyError, TMSquelch,
    TMStatusChange, TMTransaction, TMTransactions, TMValidation, TMValidatorListCollection,
    TransactionStatus, TxSetStatus, ValidatorBlobInfo, HARD_MAX_REPLY_NODES, MAX_GET_SHORT_TXS,
    MAX_HAVE_SHORT_TXS, MAX_QUERY_DEPTH, SOFT_MAX_REPLY_NODES,
};
pub use peer::{
    GossipStatsSnapshot, OverlayEvent, OverlayEventReceiver, PeerDirection, PeerId, PeerInfo,
    PeerState, TrackingState,
};
pub use tls::{
    tls_finished_session_cookie, PeerStream, TransportMode, EPHEMERAL_RSA_KEY_BITS,
    RIPPLED_DEFAULT_CIPHER_LIST,
};
pub use wire::{ProtoReader, ProtoWriter, WireType};
