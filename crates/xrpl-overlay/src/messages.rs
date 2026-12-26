//! Typed `xrpl.proto` peer messages, `ProtoMessage` trait, and `PeerMessage` dispatch enum.
//!
//! Uses pure-Rust Protobuf wire encoding/decoding via [`crate::wire`] and integrates
//! with [`xrpl_crypto`], [`xrpl_codec`], and [`xrpl_shamap`].

use std::collections::HashSet;

use bytes::{Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use xrpl_codec::{
    deserialize as codec_deserialize, deserialize_with_options, proposal_signing_bytes,
    proposal_signing_digest, serialize_for_signing, verify_validation_signature, write_vl,
    STObject,
};
use xrpl_crypto::{
    keys::normalize_ecdsa_der, sha512_half, sha512_half_prefixed, Hash256, HashPrefix, KeyType,
    NodePrivateKey, NodePublicKey, PublicKey,
};
use xrpl_shamap::{DecodedNode, LedgerHeader, SHAMap, SHAMapNodeID};

use crate::error::OverlayError;
use crate::framing::{encode_frame, max_payload_len, MessageType};
use crate::wire::{ProtoReader, ProtoWriter};

/// Soft cap on `TMLedgerData` reply nodes (`kSoftMaxReplyNodes` in `rippled`).
pub const SOFT_MAX_REPLY_NODES: usize = 8_192;

/// Hard cap on `TMGetLedger` / `TMLedgerData` node lists (`kHardMaxReplyNodes` in `rippled`).
pub const HARD_MAX_REPLY_NODES: usize = 12_288;

/// Maximum `queryDepth` allowed in `TMGetLedger` (`kMaxQueryDepth` in `rippled`).
pub const MAX_QUERY_DEPTH: u32 = 3;

/// Maximum serialized `STValidation` wire payload size in bytes (matching `xrpl-consensus`).
pub const MAX_VALIDATION_WIRE_BYTES: usize = 4_096;

/// Trait implemented by all typed XRPL Protobuf overlay messages.
pub trait ProtoMessage: Sized {
    /// Wire [`MessageType`] identifier for this message.
    const MESSAGE_TYPE: MessageType;

    /// Encodes this message in Protobuf wire format into `writer`.
    fn encode_proto(&self, writer: &mut ProtoWriter);

    /// Decodes this message from Protobuf wire bytes.
    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError>;

    /// Convenience helper returning the serialized Protobuf payload bytes.
    fn to_proto_bytes(&self) -> Bytes {
        let mut writer = ProtoWriter::new();
        self.encode_proto(&mut writer);
        writer.into_bytes()
    }
}

fn check_repeated_cap(len: usize, max: usize, field: &'static str) -> Result<(), OverlayError> {
    if len >= max {
        return Err(OverlayError::Protobuf(format!(
            "repeated field `{field}` exceeds maximum element cap ({max})"
        )));
    }
    Ok(())
}

/// Hard cap on repeated elements in `TMGetObjectByHash.objects`.
const MAX_PROTO_OBJECTS: usize = 16_384;
/// Hard cap on repeated transaction/hash elements in batch/delta/proposal messages.
const MAX_PROTO_TXS: usize = 4_096;
/// Hard cap on repeated metadata entries (manifests, endpoints, cluster nodes).
const MAX_PROTO_META_ITEMS: usize = 1_024;
/// Hard cap on SHAMap Merkle proof path nodes (max SHAMap depth is 64).
const MAX_PROTO_PROOF_PATH: usize = 64;

fn missing_field(msg: &'static str, field: &'static str) -> OverlayError {
    OverlayError::Protobuf(format!("{msg}: missing required field `{field}`"))
}

fn decode_hash256(bytes: &[u8], field: &'static str) -> Result<Hash256, OverlayError> {
    Hash256::from_slice(bytes).map_err(|_| {
        OverlayError::Protobuf(format!(
            "field `{field}` expected 32 bytes, got {}",
            bytes.len()
        ))
    })
}

fn decode_node_id_33(bytes: &[u8], field: &'static str) -> Result<[u8; 33], OverlayError> {
    if bytes.len() != 33 {
        return Err(OverlayError::Protobuf(format!(
            "field `{field}` expected 33-byte SHAMapNodeID, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 33];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Ping message direction (`TMPing.pingType`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PingType {
    /// Ping request (`ptPING = 0`).
    PtPing = 0,
    /// Pong reply (`ptPONG = 1`).
    PtPong = 1,
}

impl TryFrom<u32> for PingType {
    type Error = OverlayError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::PtPing),
            1 => Ok(Self::PtPong),
            other => Err(OverlayError::Protobuf(format!("invalid PingType {other}"))),
        }
    }
}

/// Keepalive ping/pong message (`mtPING = 3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMPing {
    /// Ping or Pong (`field 1`).
    pub ping_type: PingType,
    /// Random sequence cookie echoed by `PtPong` (`field 2`).
    pub seq: Option<u32>,
    /// Legacy ping time (`field 3`, reserved in newer `xrpl.proto`).
    pub ping_time: Option<u64>,
    /// Legacy network time (`field 4`, reserved in newer `xrpl.proto`).
    pub net_time: Option<u64>,
}

impl ProtoMessage for TMPing {
    const MESSAGE_TYPE: MessageType = MessageType::MtPing;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_varint_u32(1, self.ping_type as u32);
        if let Some(seq) = self.seq {
            writer.write_varint_u32(2, seq);
        }
        if let Some(ping_time) = self.ping_time {
            writer.write_varint_u64(3, ping_time);
        }
        if let Some(net_time) = self.net_time {
            writer.write_varint_u64(4, net_time);
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut ping_type = None;
        let mut seq = None;
        let mut ping_time = None;
        let mut net_time = None;

        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => ping_type = Some(PingType::try_from(reader.read_varint_u32(wt)?)?),
                2 => seq = Some(reader.read_varint_u32(wt)?),
                3 => ping_time = Some(reader.read_varint_u64(wt)?),
                4 => net_time = Some(reader.read_varint_u64(wt)?),
                _ => reader.skip_field(wt)?,
            }
        }

        Ok(Self {
            ping_type: ping_type.ok_or_else(|| missing_field("TMPing", "type"))?,
            seq,
            ping_time,
            net_time,
        })
    }
}

/// Peer node lifecycle status (`TMStatusChange.NodeStatus`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeStatus {
    /// Connecting (`nsCONNECTING = 1`).
    NsConnecting = 1,
    /// Connected (`nsCONNECTED = 2`).
    NsConnected = 2,
    /// Monitoring network (`nsMONITORING = 3`).
    NsMonitoring = 3,
    /// Actively validating (`nsVALIDATING = 4`).
    NsValidating = 4,
    /// Shutting down (`nsSHUTTING = 5`).
    NsShutting = 5,
}

impl TryFrom<u32> for NodeStatus {
    type Error = OverlayError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::NsConnecting),
            2 => Ok(Self::NsConnected),
            3 => Ok(Self::NsMonitoring),
            4 => Ok(Self::NsValidating),
            5 => Ok(Self::NsShutting),
            other => Err(OverlayError::Protobuf(format!(
                "invalid NodeStatus {other}"
            ))),
        }
    }
}

/// Peer node state transition event (`TMStatusChange.NodeEvent`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeEvent {
    /// Closing a ledger (`neCLOSING_LEDGER = 1`).
    NeClosingLedger = 1,
    /// Accepted a closed ledger (`neACCEPTED_LEDGER = 2`).
    NeAcceptedLedger = 2,
    /// Switched ledgers (`neSWITCHED_LEDGER = 3`).
    NeSwitchedLedger = 3,
    /// Lost sync (`neLOST_SYNC = 4`).
    NeLostSync = 4,
}

impl TryFrom<u32> for NodeEvent {
    type Error = OverlayError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::NeClosingLedger),
            2 => Ok(Self::NeAcceptedLedger),
            3 => Ok(Self::NeSwitchedLedger),
            4 => Ok(Self::NeLostSync),
            other => Err(OverlayError::Protobuf(format!("invalid NodeEvent {other}"))),
        }
    }
}

/// Peer status & ledger range announcement (`mtSTATUS_CHANGE = 34`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMStatusChange {
    /// Current node status (`field 1`).
    pub new_status: Option<NodeStatus>,
    /// Triggering event (`field 2`).
    pub new_event: Option<NodeEvent>,
    /// Current ledger sequence (`field 3`).
    pub ledger_seq: Option<u32>,
    /// Current ledger hash (`field 4`, 32 bytes).
    pub ledger_hash: Option<Hash256>,
    /// Parent ledger hash (`field 5`, 32 bytes).
    pub ledger_hash_previous: Option<Hash256>,
    /// Ripple epoch network time in seconds (`field 6`).
    pub network_time: Option<u64>,
    /// Earliest available ledger sequence (`field 7`).
    pub first_seq: Option<u32>,
    /// Latest available ledger sequence (`field 8`).
    pub last_seq: Option<u32>,
}

impl ProtoMessage for TMStatusChange {
    const MESSAGE_TYPE: MessageType = MessageType::MtStatusChange;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        if let Some(status) = self.new_status {
            writer.write_varint_u32(1, status as u32);
        }
        if let Some(event) = self.new_event {
            writer.write_varint_u32(2, event as u32);
        }
        if let Some(seq) = self.ledger_seq {
            writer.write_varint_u32(3, seq);
        }
        if let Some(hash) = self.ledger_hash {
            writer.write_bytes(4, hash.as_bytes());
        }
        if let Some(prev) = self.ledger_hash_previous {
            writer.write_bytes(5, prev.as_bytes());
        }
        if let Some(net_time) = self.network_time {
            writer.write_varint_u64(6, net_time);
        }
        if let Some(first) = self.first_seq {
            writer.write_varint_u32(7, first);
        }
        if let Some(last) = self.last_seq {
            writer.write_varint_u32(8, last);
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut msg = Self::default();

        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => msg.new_status = Some(NodeStatus::try_from(reader.read_varint_u32(wt)?)?),
                2 => msg.new_event = Some(NodeEvent::try_from(reader.read_varint_u32(wt)?)?),
                3 => msg.ledger_seq = Some(reader.read_varint_u32(wt)?),
                4 => {
                    msg.ledger_hash = Some(decode_hash256(reader.read_bytes(wt)?, "ledgerHash")?);
                }
                5 => {
                    msg.ledger_hash_previous = Some(decode_hash256(
                        reader.read_bytes(wt)?,
                        "ledgerHashPrevious",
                    )?);
                }
                6 => msg.network_time = Some(reader.read_varint_u64(wt)?),
                7 => msg.first_seq = Some(reader.read_varint_u32(wt)?),
                8 => msg.last_seq = Some(reader.read_varint_u32(wt)?),
                _ => reader.skip_field(wt)?,
            }
        }

        Ok(msg)
    }
}

/// Consensus proposal message (`mtPROPOSE_LEDGER = 33`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMProposeSet {
    /// Proposal sequence number within the round (`field 1`).
    pub propose_seq: u32,
    /// Candidate transaction-set SHAMap root hash (`field 2`, 32 bytes).
    pub current_tx_hash: Hash256,
    /// Validator `NodePublicKey` bytes (`field 3`, 33 bytes).
    pub node_pub_key: Vec<u8>,
    /// Proposed close time in Ripple epoch seconds (`field 4`).
    pub close_time: u32,
    /// Signature over `PRP\0 || proposeSeq || closeTime || previousLedger || currentTxHash` (`field 5`).
    pub signature: Vec<u8>,
    /// Parent ledger hash (`field 6`, 32 bytes).
    pub previous_ledger: Hash256,
    /// Deprecated signature-checked hint (`field 7`).
    pub checked_signature: Option<bool>,
    /// Optional added transaction hashes (`field 10`).
    pub added_transactions: Vec<Hash256>,
    /// Optional removed transaction hashes (`field 11`).
    pub removed_transactions: Vec<Hash256>,
    /// Deprecated relay hop count (`field 12`).
    pub hops: Option<u32>,
    /// Local runtime hint set by the per-peer reader task after verifying the `PRP\0`
    /// cryptographic signature against `node_pub_key`. Never serialized on the wire.
    #[serde(skip)]
    pub sig_preverified: bool,
}

impl TMProposeSet {
    /// Returns the 76-byte canonical `PRP\0` proposal signing preimage.
    #[must_use]
    pub fn signing_bytes(&self) -> [u8; 76] {
        proposal_signing_bytes(
            self.propose_seq,
            self.close_time,
            &self.previous_ledger,
            &self.current_tx_hash,
        )
    }

    /// Returns the 32-byte proposal signing digest `sha512_half(PRP\0 || ...)`.
    #[must_use]
    pub fn signing_digest(&self) -> Hash256 {
        proposal_signing_digest(
            self.propose_seq,
            self.close_time,
            &self.previous_ledger,
            &self.current_tx_hash,
        )
    }

    /// Computes `rippled`'s proposal suppression ID for relay deduplication.
    ///
    /// Matches `RCLCxPeerPos::calcSuppression`:
    /// `sha512_half(currentTxHash || previousLedger || proposeSeq_BE || closeTime_BE || VL(nodePubKey) || VL(canonical_signature))`,
    /// normalizing secp256k1 signatures to canonical low-S DER so high-S malleable twins
    /// map to the same suppression ID.
    #[must_use]
    pub fn suppression_id(&self) -> Hash256 {
        let normalized_sig;
        let sig_bytes =
            if PublicKey::public_key_type(&self.node_pub_key) == Some(KeyType::Secp256k1) {
                if let Some(norm) = normalize_ecdsa_der(&self.signature) {
                    normalized_sig = norm;
                    normalized_sig.as_slice()
                } else {
                    &self.signature
                }
            } else {
                &self.signature
            };
        let mut buf = Vec::with_capacity(80 + self.node_pub_key.len() + sig_bytes.len());
        buf.extend_from_slice(self.current_tx_hash.as_bytes());
        buf.extend_from_slice(self.previous_ledger.as_bytes());
        buf.extend_from_slice(&self.propose_seq.to_be_bytes());
        buf.extend_from_slice(&self.close_time.to_be_bytes());
        let _ = write_vl(&self.node_pub_key, &mut buf);
        let _ = write_vl(sig_bytes, &mut buf);
        Hash256(sha512_half(&buf))
    }

    /// Signs this proposal in place using `private_key` and `key_type`.
    pub fn sign(
        &mut self,
        private_key: &NodePrivateKey,
        key_type: KeyType,
    ) -> Result<(), OverlayError> {
        let pk = private_key.derive_public_key(key_type)?;
        self.node_pub_key = pk.as_bytes().to_vec();
        let sig = match key_type {
            KeyType::Secp256k1 => {
                let digest = self.signing_digest();
                private_key.sign_digest(digest.as_bytes())?
            }
            KeyType::Ed25519 => {
                let preimage = self.signing_bytes();
                private_key.sign_prefixed(
                    KeyType::Ed25519,
                    HashPrefix::Proposal,
                    &[&preimage[4..]],
                )?
            }
        };
        self.signature = sig.into_bytes();
        self.sig_preverified = false;
        Ok(())
    }

    /// Verifies `self.signature` against `self.node_pub_key`.
    pub fn verify_signature(&self) -> Result<bool, OverlayError> {
        let pk = NodePublicKey::from_slice(&self.node_pub_key)?;
        let ok = match pk.key_type() {
            KeyType::Secp256k1 => {
                let digest = self.signing_digest();
                pk.verify_digest(digest.as_bytes(), &self.signature, false)
            }
            KeyType::Ed25519 => {
                let preimage = self.signing_bytes();
                pk.verify_prefixed(HashPrefix::Proposal, &[&preimage[4..]], &self.signature)
            }
        };
        Ok(ok)
    }
}

impl ProtoMessage for TMProposeSet {
    const MESSAGE_TYPE: MessageType = MessageType::MtProposeLedger;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_varint_u32(1, self.propose_seq);
        writer.write_bytes(2, self.current_tx_hash.as_bytes());
        writer.write_bytes(3, &self.node_pub_key);
        writer.write_varint_u32(4, self.close_time);
        writer.write_bytes(5, &self.signature);
        writer.write_bytes(6, self.previous_ledger.as_bytes());
        if let Some(checked) = self.checked_signature {
            writer.write_bool(7, checked);
        }
        for tx in &self.added_transactions {
            writer.write_bytes(10, tx.as_bytes());
        }
        for tx in &self.removed_transactions {
            writer.write_bytes(11, tx.as_bytes());
        }
        if let Some(hops) = self.hops {
            writer.write_varint_u32(12, hops);
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut propose_seq = None;
        let mut current_tx_hash = None;
        let mut node_pub_key = None;
        let mut close_time = None;
        let mut signature = None;
        let mut previous_ledger = None;
        let mut checked_signature = None;
        let mut added_transactions = Vec::new();
        let mut removed_transactions = Vec::new();
        let mut hops = None;

        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => propose_seq = Some(reader.read_varint_u32(wt)?),
                2 => {
                    current_tx_hash =
                        Some(decode_hash256(reader.read_bytes(wt)?, "currentTxHash")?);
                }
                3 => node_pub_key = Some(reader.read_bytes(wt)?.to_vec()),
                4 => close_time = Some(reader.read_varint_u32(wt)?),
                5 => signature = Some(reader.read_bytes(wt)?.to_vec()),
                6 => {
                    previous_ledger =
                        Some(decode_hash256(reader.read_bytes(wt)?, "previousledger")?);
                }
                7 => checked_signature = Some(reader.read_bool(wt)?),
                10 => {
                    check_repeated_cap(
                        added_transactions.len(),
                        MAX_PROTO_TXS,
                        "addedTransactions",
                    )?;
                    added_transactions
                        .push(decode_hash256(reader.read_bytes(wt)?, "addedTransactions")?);
                }
                11 => {
                    check_repeated_cap(
                        removed_transactions.len(),
                        MAX_PROTO_TXS,
                        "removedTransactions",
                    )?;
                    removed_transactions.push(decode_hash256(
                        reader.read_bytes(wt)?,
                        "removedTransactions",
                    )?);
                }
                12 => hops = Some(reader.read_varint_u32(wt)?),
                _ => reader.skip_field(wt)?,
            }
        }

        Ok(Self {
            propose_seq: propose_seq.ok_or_else(|| missing_field("TMProposeSet", "proposeSeq"))?,
            current_tx_hash: current_tx_hash
                .ok_or_else(|| missing_field("TMProposeSet", "currentTxHash"))?,
            node_pub_key: node_pub_key
                .ok_or_else(|| missing_field("TMProposeSet", "nodePubKey"))?,
            close_time: close_time.ok_or_else(|| missing_field("TMProposeSet", "closeTime"))?,
            signature: signature.ok_or_else(|| missing_field("TMProposeSet", "signature"))?,
            previous_ledger: previous_ledger
                .ok_or_else(|| missing_field("TMProposeSet", "previousledger"))?,
            checked_signature,
            added_transactions,
            removed_transactions,
            hops,
            sig_preverified: false,
        })
    }
}

/// Ledger validation relay message (`mtVALIDATION = 41`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMValidation {
    /// Canonical XRPL binary-encoded `STValidation` (`field 1`).
    pub validation: Vec<u8>,
    /// Deprecated signature-checked flag (`field 2`).
    pub checked_signature: Option<bool>,
    /// Deprecated hop count (`field 3`).
    pub hops: Option<u32>,
    /// Local runtime hint set by the per-peer reader task after verifying the `VAL\0`
    /// cryptographic signature. Never serialized on the wire.
    #[serde(skip)]
    pub sig_preverified: bool,
}

impl TMValidation {
    /// Returns the raw wire deduplication key `sha512_half(validation)`.
    #[must_use]
    pub fn key(&self) -> Hash256 {
        Hash256(sha512_half(&self.validation))
    }

    /// Decodes the inner `STValidation` binary blob into an [`STObject`].
    pub fn decode_stobject(&self) -> Result<STObject, OverlayError> {
        Ok(codec_deserialize(&self.validation)?)
    }

    /// Enforces [`MAX_VALIDATION_WIRE_BYTES`], decodes the inner `STValidation` binary blob,
    /// and rejects any unexpected non-signing `STObject` field other than `sf::SIGNATURE`
    /// (matching `xrpl-consensus` and `xrpl-light-core`).
    pub fn decode_strict_stobject(&self) -> Result<STObject, OverlayError> {
        if self.validation.len() > MAX_VALIDATION_WIRE_BYTES {
            return Err(OverlayError::PayloadTooLarge {
                size: self.validation.len(),
                max: MAX_VALIDATION_WIRE_BYTES,
            });
        }
        let obj = self.decode_stobject()?;
        for (field, _) in obj.iter() {
            if !field.is_signing && *field != xrpl_codec::sf::SIGNATURE {
                return Err(OverlayError::InvalidRequest(format!(
                    "unexpected non-signing field {} in TMValidation",
                    field.name
                )));
            }
        }
        Ok(obj)
    }

    /// Computes the canonical signing-field deduplication key `sha512_half(serialize_for_signing(obj))`.
    ///
    /// Hashing only the canonical signing fields ensures mutating non-signing `STObject` fields
    /// or `sf::SIGNATURE` cannot bypass peer-edge consensus deduplication.
    pub fn signing_key_from_stobject(obj: &STObject) -> Result<Hash256, OverlayError> {
        let signing_bytes = serialize_for_signing(obj)?;
        Ok(Hash256(sha512_half(&signing_bytes)))
    }

    /// Enforces [`MAX_VALIDATION_WIRE_BYTES`] and returns the canonical signing-field
    /// deduplication key `sha512_half(serialize_for_signing(obj))`.
    pub fn signing_key(&self) -> Result<Hash256, OverlayError> {
        if self.validation.len() > MAX_VALIDATION_WIRE_BYTES {
            return Err(OverlayError::PayloadTooLarge {
                size: self.validation.len(),
                max: MAX_VALIDATION_WIRE_BYTES,
            });
        }
        let obj = self.decode_stobject()?;
        Self::signing_key_from_stobject(&obj)
    }

    /// Deserializes, enforces [`MAX_VALIDATION_WIRE_BYTES`] and strict signing-field rules,
    /// and verifies the `STValidation` `Signature` (`VAL\0`).
    pub fn verify_signature(&self) -> Result<bool, OverlayError> {
        let obj = self.decode_strict_stobject()?;
        Ok(verify_validation_signature(&obj)?)
    }

    /// Checks `SigningPubKey` against `trusted` (when `Some`) and verifies the `VAL\0`
    /// cryptographic signature on an already-validated [`STObject`].
    pub(crate) fn verify_stobject_if_trusted(
        obj: &STObject,
        trusted: Option<&std::collections::HashSet<Vec<u8>>>,
    ) -> Result<Option<bool>, OverlayError> {
        if let Some(set) = trusted {
            let Some(pk) = obj.get_vl(&xrpl_codec::sf::SIGNING_PUB_KEY) else {
                return Ok(None);
            };
            if !set.contains(pk) {
                return Ok(None);
            }
        }
        Ok(Some(verify_validation_signature(obj)?))
    }

    /// Decodes the `STValidation` once, enforces [`MAX_VALIDATION_WIRE_BYTES`] and rejects
    /// unexpected non-signing fields, checks `SigningPubKey` against `trusted` (when `Some`),
    /// and only runs cryptographic signature verification for trusted signers.
    ///
    /// Returns `Ok(None)` when `trusted` is `Some` and the signer is not in the set.
    pub fn verify_signature_if_trusted(
        &self,
        trusted: Option<&std::collections::HashSet<Vec<u8>>>,
    ) -> Result<Option<bool>, OverlayError> {
        let obj = self.decode_strict_stobject()?;
        Self::verify_stobject_if_trusted(&obj, trusted)
    }
}

impl ProtoMessage for TMValidation {
    const MESSAGE_TYPE: MessageType = MessageType::MtValidation;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_bytes(1, &self.validation);
        if let Some(checked) = self.checked_signature {
            writer.write_bool(2, checked);
        }
        if let Some(hops) = self.hops {
            writer.write_varint_u32(3, hops);
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut validation = None;
        let mut checked_signature = None;
        let mut hops = None;

        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => validation = Some(reader.read_bytes(wt)?.to_vec()),
                2 => checked_signature = Some(reader.read_bool(wt)?),
                3 => hops = Some(reader.read_varint_u32(wt)?),
                _ => reader.skip_field(wt)?,
            }
        }

        Ok(Self {
            validation: validation.ok_or_else(|| missing_field("TMValidation", "validation"))?,
            checked_signature,
            hops,
            sig_preverified: false,
        })
    }
}

/// Transaction relay status (`TMTransaction.TransactionStatus`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransactionStatus {
    /// New transaction (`tsNEW = 1`).
    TsNew = 1,
    /// Applied to current open ledger (`tsCURRENT = 2`).
    TsCurrent = 2,
    /// Committed in a closed ledger (`tsCOMMITTED = 3`).
    TsCommitted = 3,
    /// Rejected due to conflict (`tsREJECT_CONFLICT = 4`).
    TsRejectConflict = 4,
    /// Rejected as malformed/invalid (`tsREJECT_INVALID = 5`).
    TsRejectInvalid = 5,
    /// Rejected for insufficient funds (`tsREJECT_FUNDS = 6`).
    TsRejectFunds = 6,
    /// Held pending sequence (`tsHELD_SEQ = 7`).
    TsHeldSeq = 7,
    /// Held pending ledger (`tsHELD_LEDGER = 8`).
    TsHeldLedger = 8,
}

impl TryFrom<u32> for TransactionStatus {
    type Error = OverlayError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::TsNew),
            2 => Ok(Self::TsCurrent),
            3 => Ok(Self::TsCommitted),
            4 => Ok(Self::TsRejectConflict),
            5 => Ok(Self::TsRejectInvalid),
            6 => Ok(Self::TsRejectFunds),
            7 => Ok(Self::TsHeldSeq),
            8 => Ok(Self::TsHeldLedger),
            other => Err(OverlayError::Protobuf(format!(
                "invalid TransactionStatus {other}"
            ))),
        }
    }
}

/// Single relayed transaction (`mtTRANSACTION = 30`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMTransaction {
    /// Canonical XRPL binary-encoded signed transaction (`field 1`).
    pub raw_transaction: Vec<u8>,
    /// Transaction status (`field 2`).
    pub status: TransactionStatus,
    /// Receive timestamp in Ripple epoch seconds (`field 3`).
    pub receive_timestamp: Option<u64>,
    /// Not applied directly to the open ledger (`field 4`).
    pub deferred: Option<bool>,
}

impl TMTransaction {
    /// Computes the canonical XRPL transaction ID: `sha512_half(TXN\0 || raw_transaction)`.
    #[must_use]
    pub fn transaction_id(&self) -> Hash256 {
        Hash256(sha512_half_prefixed(
            HashPrefix::TransactionId,
            &[&self.raw_transaction],
        ))
    }

    /// Decodes `raw_transaction` into an [`STObject`].
    pub fn decode_stobject(&self) -> Result<STObject, OverlayError> {
        Ok(deserialize_with_options(&self.raw_transaction, false)?)
    }
}

impl ProtoMessage for TMTransaction {
    const MESSAGE_TYPE: MessageType = MessageType::MtTransaction;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_bytes(1, &self.raw_transaction);
        writer.write_varint_u32(2, self.status as u32);
        if let Some(ts) = self.receive_timestamp {
            writer.write_varint_u64(3, ts);
        }
        if let Some(deferred) = self.deferred {
            writer.write_bool(4, deferred);
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut raw_transaction = None;
        let mut status = None;
        let mut receive_timestamp = None;
        let mut deferred = None;

        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => {
                    let raw = reader.read_bytes(wt)?;
                    let max = max_payload_len(MessageType::MtTransaction);
                    if raw.len() > max {
                        return Err(OverlayError::PayloadTooLarge {
                            size: raw.len(),
                            max,
                        });
                    }
                    raw_transaction = Some(raw.to_vec());
                }
                2 => status = Some(TransactionStatus::try_from(reader.read_varint_u32(wt)?)?),
                3 => receive_timestamp = Some(reader.read_varint_u64(wt)?),
                4 => deferred = Some(reader.read_bool(wt)?),
                _ => reader.skip_field(wt)?,
            }
        }

        Ok(Self {
            raw_transaction: raw_transaction
                .ok_or_else(|| missing_field("TMTransaction", "rawTransaction"))?,
            status: status.ok_or_else(|| missing_field("TMTransaction", "status"))?,
            receive_timestamp,
            deferred,
        })
    }
}

/// Maximum decompressed size accepted for a zstd-compressed `TMTransactions` payload (2 MiB).
/// Senders cap raw batches at 1 MiB, so 2 MiB leaves 2x headroom while bounding CPU/RAM amplification.
const MAX_ZSTD_TX_BATCH_BYTES: usize = 2 * 1024 * 1024;
/// Maximum zstd sliding window log (`2^21 = 2 MiB`) permitted for `TMTransactions` decompression.
const MAX_ZSTD_TX_WINDOW_LOG: u32 = 21;

/// Batched transaction relay (`mtTRANSACTIONS = 64`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMTransactions {
    /// Relayed transactions (`field 1`, or zstd-compressed field-1 stream in `field 2`).
    pub transactions: Vec<TMTransaction>,
}

impl TMTransactions {
    /// Encodes `self` as an `mtTRANSACTIONS` wire frame, using zstd field-2 compression
    /// when `use_zstd` is negotiated, `transactions.len() >= 4`, the raw payload fits within
    /// `MAX_ZSTD_TX_BATCH_BYTES`, and compression shrinks the payload.
    pub fn encode_frame_zstd(
        &self,
        use_zstd: bool,
        dst: &mut BytesMut,
    ) -> Result<(), OverlayError> {
        let mut raw = ProtoWriter::new();
        for tx in &self.transactions {
            raw.write_message(1, |sub| tx.encode_proto(sub));
        }
        let raw_bytes = raw.into_bytes();
        if use_zstd && self.transactions.len() >= 4 && raw_bytes.len() <= MAX_ZSTD_TX_BATCH_BYTES {
            if let Ok(compressed) = zstd::bulk::compress(&raw_bytes, 1) {
                if compressed.len().saturating_add(4) < raw_bytes.len() {
                    let mut zstd_writer = ProtoWriter::new();
                    zstd_writer.write_bytes(2, &compressed);
                    let payload = zstd_writer.into_bytes();
                    return encode_frame(MessageType::MtTransactions, &payload, dst);
                }
            }
        }
        encode_frame(MessageType::MtTransactions, &raw_bytes, dst)
    }

    /// Decodes `TMTransactions` from protobuf bytes, returning `(batch, decompressed_bytes)`.
    ///
    /// When `allow_zstd` is `false`, any zstd-compressed field 2 is rejected.
    /// Mixing uncompressed field 1 (or unknown outer fields) with zstd field 2 is rejected.
    /// `extra_decompressed_bytes` is `decompressed.len().saturating_sub(compressed.len())`
    /// (`0` for uncompressed field-1 payloads).
    pub fn decode_proto_with_options(
        bytes: &[u8],
        allow_zstd: bool,
    ) -> Result<(Self, usize), OverlayError> {
        use std::io::Read;

        let mut reader = ProtoReader::new(bytes);
        let mut transactions = Vec::new();
        let mut saw_uncompressed_field = false;
        let mut saw_zstd_field = false;
        let mut saw_unknown_field = false;
        let mut extra_decompressed_bytes = 0usize;
        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => {
                    if saw_zstd_field {
                        return Err(OverlayError::Protobuf(
                            "cannot mix uncompressed field 1 and zstd field 2 in TMTransactions"
                                .to_owned(),
                        ));
                    }
                    saw_uncompressed_field = true;
                    check_repeated_cap(transactions.len(), MAX_PROTO_TXS, "transactions")?;
                    let sub = reader.read_bytes(wt)?;
                    transactions.push(TMTransaction::decode_proto(sub)?);
                }
                2 => {
                    if !allow_zstd {
                        return Err(OverlayError::Protobuf(
                            "unexpected zstd TMTransactions field 2 without txzstd=1 negotiation"
                                .to_owned(),
                        ));
                    }
                    if saw_zstd_field {
                        return Err(OverlayError::Protobuf(
                            "duplicate zstd TMTransactions field 2".to_owned(),
                        ));
                    }
                    if saw_uncompressed_field || saw_unknown_field {
                        return Err(OverlayError::Protobuf(
                            "zstd TMTransactions field 2 cannot be combined with other outer fields"
                                .to_owned(),
                        ));
                    }
                    saw_zstd_field = true;
                    let compressed = reader.read_bytes(wt)?;
                    let mut decoder =
                        zstd::stream::read::Decoder::new(compressed).map_err(|e| {
                            OverlayError::Protobuf(format!(
                                "invalid zstd TMTransactions payload: {e}"
                            ))
                        })?;
                    decoder
                        .window_log_max(MAX_ZSTD_TX_WINDOW_LOG)
                        .map_err(|e| {
                            OverlayError::Protobuf(format!(
                                "failed to configure zstd window_log_max: {e}"
                            ))
                        })?;
                    let mut decompressed = Vec::new();
                    decoder
                        .take(MAX_ZSTD_TX_BATCH_BYTES as u64 + 1)
                        .read_to_end(&mut decompressed)
                        .map_err(|e| {
                            OverlayError::Protobuf(format!(
                                "failed to decompress zstd TMTransactions payload: {e}"
                            ))
                        })?;
                    if decompressed.len() > MAX_ZSTD_TX_BATCH_BYTES {
                        return Err(OverlayError::Protobuf(format!(
                            "zstd TMTransactions payload exceeds {MAX_ZSTD_TX_BATCH_BYTES} bytes"
                        )));
                    }
                    extra_decompressed_bytes = decompressed.len().saturating_sub(compressed.len());
                    let mut inner = ProtoReader::new(&decompressed);
                    while let Some((inner_field, inner_wt)) = inner.read_tag()? {
                        match inner_field {
                            1 => {
                                check_repeated_cap(
                                    transactions.len(),
                                    MAX_PROTO_TXS,
                                    "transactions",
                                )?;
                                let sub = inner.read_bytes(inner_wt)?;
                                transactions.push(TMTransaction::decode_proto(sub)?);
                            }
                            _ => {
                                return Err(OverlayError::Protobuf(format!(
                                    "unexpected field {inner_field} in zstd TMTransactions payload"
                                )));
                            }
                        }
                    }
                }
                _ => {
                    if saw_zstd_field {
                        return Err(OverlayError::Protobuf(
                            "unexpected outer field alongside zstd TMTransactions field 2"
                                .to_owned(),
                        ));
                    }
                    saw_unknown_field = true;
                    reader.skip_field(wt)?;
                }
            }
        }
        Ok((Self { transactions }, extra_decompressed_bytes))
    }
}

impl ProtoMessage for TMTransactions {
    const MESSAGE_TYPE: MessageType = MessageType::MtTransactions;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        for tx in &self.transactions {
            writer.write_message(1, |sub| tx.encode_proto(sub));
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        Self::decode_proto_with_options(bytes, true).map(|(msg, _)| msg)
    }
}

/// Type of ledger information requested or returned (`TMLedgerInfoType`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TMLedgerInfoType {
    /// Base ledger header + optional root inner nodes (`liBASE = 0`).
    LiBase = 0,
    /// Transaction SHAMap nodes (`liTX_NODE = 1`).
    LiTxNode = 1,
    /// Account state SHAMap nodes (`liAS_NODE = 2`).
    LiAsNode = 2,
    /// Consensus transaction-set candidate nodes (`liTS_CANDIDATE = 3`).
    LiTsCandidate = 3,
}

impl TryFrom<u32> for TMLedgerInfoType {
    type Error = OverlayError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::LiBase),
            1 => Ok(Self::LiTxNode),
            2 => Ok(Self::LiAsNode),
            3 => Ok(Self::LiTsCandidate),
            other => Err(OverlayError::Protobuf(format!(
                "invalid TMLedgerInfoType {other}"
            ))),
        }
    }
}

/// Target ledger category (`TMLedgerType`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TMLedgerType {
    /// Accepted/validated ledger (`ltACCEPTED = 0`).
    LtAccepted = 0,
    /// Current open ledger (`ltCURRENT = 1`, legacy).
    LtCurrent = 1,
    /// Last closed ledger (`ltCLOSED = 2`).
    LtClosed = 2,
}

impl TryFrom<u32> for TMLedgerType {
    type Error = OverlayError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::LtAccepted),
            1 => Ok(Self::LtCurrent),
            2 => Ok(Self::LtClosed),
            other => Err(OverlayError::Protobuf(format!(
                "invalid TMLedgerType {other}"
            ))),
        }
    }
}

/// Ledger query mode (`TMQueryType`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TMQueryType {
    /// Indirect query (`qtINDIRECT = 0`).
    QtIndirect = 0,
}

impl TryFrom<u32> for TMQueryType {
    type Error = OverlayError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::QtIndirect),
            other => Err(OverlayError::Protobuf(format!(
                "invalid TMQueryType {other}"
            ))),
        }
    }
}

mod serde_node_ids {
    use serde::{de, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(ids: &[[u8; 33]], serializer: S) -> Result<S::Ok, S::Error> {
        let slices: Vec<&[u8]> = ids.iter().map(|id| id.as_slice()).collect();
        slices.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<[u8; 33]>, D::Error> {
        let raw: Vec<Vec<u8>> = serde::Deserialize::deserialize(deserializer)?;
        raw.into_iter()
            .map(|v| {
                v.try_into()
                    .map_err(|_| de::Error::custom("expected 33-byte SHAMapNodeID"))
            })
            .collect()
    }
}

/// Request for ledger headers, SHAMap nodes, or candidate tx sets (`mtGET_LEDGER = 31`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMGetLedger {
    /// Requested info type (`field 1`).
    pub itype: TMLedgerInfoType,
    /// Optional ledger type (`field 2`).
    pub ltype: Option<TMLedgerType>,
    /// Target ledger or tx-set hash (`field 3`, 32 bytes).
    pub ledger_hash: Option<Hash256>,
    /// Target ledger sequence (`field 4`).
    pub ledger_seq: Option<u32>,
    /// 33-byte serialized `SHAMapNodeID`s (`field 5`).
    #[serde(with = "serde_node_ids")]
    pub node_ids: Vec<[u8; 33]>,
    /// Opaque request cookie (`field 6`).
    pub request_cookie: Option<u64>,
    /// Optional query type (`field 7`).
    pub query_type: Option<TMQueryType>,
    /// Optional subtree query depth (`field 8`, `<= 3`).
    pub query_depth: Option<u32>,
}

impl TMGetLedger {
    /// Validates `TMGetLedger` invariants matching `rippled` `PeerImp.cpp`.
    pub fn validate(&self) -> Result<(), OverlayError> {
        if self.itype == TMLedgerInfoType::LiTsCandidate {
            if self.ledger_hash.is_none() {
                return Err(OverlayError::InvalidRequest(
                    "liTS_CANDIDATE requires ledger_hash".to_owned(),
                ));
            }
        } else if self.ledger_hash.is_none()
            && self.ledger_seq.is_none()
            && self.ltype != Some(TMLedgerType::LtClosed)
        {
            return Err(OverlayError::InvalidRequest(
                "TMGetLedger requires ledger_hash, ledger_seq, or ltype=LtClosed".to_owned(),
            ));
        }

        if let Some(depth) = self.query_depth {
            if self.itype == TMLedgerInfoType::LiBase {
                return Err(OverlayError::InvalidRequest(
                    "query_depth is invalid for liBASE".to_owned(),
                ));
            }
            if depth > MAX_QUERY_DEPTH {
                return Err(OverlayError::InvalidRequest(format!(
                    "query_depth {depth} exceeds max {MAX_QUERY_DEPTH}"
                )));
            }
        }

        if self.itype != TMLedgerInfoType::LiBase {
            if self.node_ids.is_empty() || self.node_ids.len() > HARD_MAX_REPLY_NODES {
                return Err(OverlayError::InvalidRequest(format!(
                    "node_ids count {} out of range 1..={HARD_MAX_REPLY_NODES}",
                    self.node_ids.len()
                )));
            }
            for raw in &self.node_ids {
                let _ = SHAMapNodeID::from_bytes(raw)?;
            }
        }
        Ok(())
    }

    /// Parses all `node_ids` into validated [`SHAMapNodeID`]s.
    pub fn parsed_node_ids(&self) -> Result<Vec<SHAMapNodeID>, OverlayError> {
        self.node_ids
            .iter()
            .map(|raw| Ok(SHAMapNodeID::from_bytes(raw)?))
            .collect()
    }
}

impl ProtoMessage for TMGetLedger {
    const MESSAGE_TYPE: MessageType = MessageType::MtGetLedger;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_varint_u32(1, self.itype as u32);
        if let Some(ltype) = self.ltype {
            writer.write_varint_u32(2, ltype as u32);
        }
        if let Some(hash) = self.ledger_hash {
            writer.write_bytes(3, hash.as_bytes());
        }
        if let Some(seq) = self.ledger_seq {
            writer.write_varint_u32(4, seq);
        }
        for id in &self.node_ids {
            writer.write_bytes(5, id);
        }
        if let Some(cookie) = self.request_cookie {
            writer.write_varint_u64(6, cookie);
        }
        if let Some(qt) = self.query_type {
            writer.write_varint_u32(7, qt as u32);
        }
        if let Some(depth) = self.query_depth {
            writer.write_varint_u32(8, depth);
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut itype = None;
        let mut ltype = None;
        let mut ledger_hash = None;
        let mut ledger_seq = None;
        let mut node_ids = Vec::new();
        let mut request_cookie = None;
        let mut query_type = None;
        let mut query_depth = None;

        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => itype = Some(TMLedgerInfoType::try_from(reader.read_varint_u32(wt)?)?),
                2 => ltype = Some(TMLedgerType::try_from(reader.read_varint_u32(wt)?)?),
                3 => {
                    ledger_hash = Some(decode_hash256(reader.read_bytes(wt)?, "ledgerHash")?);
                }
                4 => ledger_seq = Some(reader.read_varint_u32(wt)?),
                5 => {
                    check_repeated_cap(node_ids.len(), HARD_MAX_REPLY_NODES, "nodeIDs")?;
                    node_ids.push(decode_node_id_33(reader.read_bytes(wt)?, "nodeIDs")?);
                }
                6 => request_cookie = Some(reader.read_varint_u64(wt)?),
                7 => query_type = Some(TMQueryType::try_from(reader.read_varint_u32(wt)?)?),
                8 => query_depth = Some(reader.read_varint_u32(wt)?),
                _ => reader.skip_field(wt)?,
            }
        }

        Ok(Self {
            itype: itype.ok_or_else(|| missing_field("TMGetLedger", "itype"))?,
            ltype,
            ledger_hash,
            ledger_seq,
            node_ids,
            request_cookie,
            query_type,
            query_depth,
        })
    }
}

/// Reply error code in `TMLedgerData` / `TMProofPathResponse` / `TMReplayDeltaResponse`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TMReplyError {
    /// Requested ledger is not available (`reNO_LEDGER = 1`).
    ReNoLedger = 1,
    /// Requested node(s) are not available (`reNO_NODE = 2`).
    ReNoNode = 2,
    /// Request was malformed (`reBAD_REQUEST = 3`).
    ReBadRequest = 3,
}

impl TryFrom<u32> for TMReplyError {
    type Error = OverlayError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::ReNoLedger),
            2 => Ok(Self::ReNoNode),
            3 => Ok(Self::ReBadRequest),
            other => Err(OverlayError::Protobuf(format!(
                "invalid TMReplyError {other}"
            ))),
        }
    }
}

/// Serialized ledger/SHAMap node entry inside [`TMLedgerData`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMLedgerNode {
    /// Wire-serialized node bytes or raw 118B `LedgerHeader` (`field 1`).
    pub nodedata: Vec<u8>,
    /// Legacy (`< XRPL/2.3`) 33-byte `SHAMapNodeID` (`field 2`).
    pub nodeid: Option<Vec<u8>>,
    /// `>= XRPL/2.3` 33-byte `SHAMapNodeID` for inner nodes (`field 3`).
    pub id: Option<Vec<u8>>,
    /// `>= XRPL/2.3` tree depth (`0..=64`) for leaf nodes (`field 4`).
    pub depth: Option<u32>,
}

impl TMLedgerNode {
    /// Constructs a [`TMLedgerNode`] from a `SHAMapNodeID` and wire-serialized node bytes.
    #[must_use]
    pub fn from_shamap_node(id: &SHAMapNodeID, wire_bytes: Vec<u8>, use_v2_3: bool) -> Self {
        if use_v2_3 {
            if let Ok(DecodedNode::Leaf { .. }) = DecodedNode::from_wire_bytes(&wire_bytes) {
                return Self {
                    nodedata: wire_bytes,
                    nodeid: None,
                    id: None,
                    depth: Some(u32::from(id.depth())),
                };
            }
            Self {
                nodedata: wire_bytes,
                nodeid: None,
                id: Some(id.to_bytes().to_vec()),
                depth: None,
            }
        } else {
            Self {
                nodedata: wire_bytes,
                nodeid: Some(id.to_bytes().to_vec()),
                id: None,
                depth: None,
            }
        }
    }

    /// Resolves this node's [`SHAMapNodeID`] supporting both `< XRPL/2.3` (`nodeid`)
    /// and `>= XRPL/2.3` (`id` / `depth`) encodings.
    ///
    /// Returns `Ok(None)` when none of `nodeid`/`id`/`depth` are set (e.g. `liBASE`).
    pub fn resolve_node_id(&self) -> Result<Option<SHAMapNodeID>, OverlayError> {
        if let Some(raw) = &self.nodeid {
            return Ok(Some(SHAMapNodeID::from_bytes(raw)?));
        }
        if let Some(raw) = &self.id {
            return Ok(Some(SHAMapNodeID::from_bytes(raw)?));
        }
        if let Some(depth_u32) = self.depth {
            let depth = u8::try_from(depth_u32).map_err(|_| {
                OverlayError::Protobuf(format!("TMLedgerNode depth {depth_u32} out of range"))
            })?;
            let decoded = DecodedNode::from_wire_bytes(&self.nodedata)?;
            let DecodedNode::Leaf { key, .. } = decoded else {
                return Err(OverlayError::Protobuf(
                    "TMLedgerNode with `depth` must contain a SHAMap leaf".to_owned(),
                ));
            };
            return Ok(Some(SHAMapNodeID::new(depth, key)?));
        }
        Ok(None)
    }

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_bytes(1, &self.nodedata);
        if let Some(nodeid) = &self.nodeid {
            writer.write_bytes(2, nodeid);
        }
        if let Some(id) = &self.id {
            writer.write_bytes(3, id);
        }
        if let Some(depth) = self.depth {
            writer.write_varint_u32(4, depth);
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut nodedata = None;
        let mut nodeid = None;
        let mut id = None;
        let mut depth = None;

        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => nodedata = Some(reader.read_bytes(wt)?.to_vec()),
                2 => nodeid = Some(reader.read_bytes(wt)?.to_vec()),
                3 => {
                    id = Some(reader.read_bytes(wt)?.to_vec());
                    depth = None;
                }
                4 => {
                    depth = Some(reader.read_varint_u32(wt)?);
                    id = None;
                }
                _ => reader.skip_field(wt)?,
            }
        }

        Ok(Self {
            nodedata: nodedata.ok_or_else(|| missing_field("TMLedgerNode", "nodedata"))?,
            nodeid,
            id,
            depth,
        })
    }
}

/// Decoded `LiBase` payload: `(LedgerHeader, optional_state_root_wire, optional_tx_root_wire)`.
pub type DecodedBaseLedger<'a> = (LedgerHeader, Option<&'a [u8]>, Option<&'a [u8]>);

/// Response carrying ledger header or SHAMap nodes (`mtLEDGER_DATA = 32`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMLedgerData {
    /// Ledger or tx-set hash (`field 1`, 32 bytes).
    pub ledger_hash: Hash256,
    /// Ledger sequence (`field 2`, `0` for `LiTsCandidate`).
    pub ledger_seq: u32,
    /// Info type (`field 3`).
    pub info_type: TMLedgerInfoType,
    /// Returned ledger nodes (`field 4`).
    pub nodes: Vec<TMLedgerNode>,
    /// Optional 32-bit request cookie (`field 5`).
    pub request_cookie: Option<u32>,
    /// Optional reply error (`field 6`).
    pub error: Option<TMReplyError>,
}

impl TMLedgerData {
    /// Builds a `LiBase` [`TMLedgerData`] response from a [`LedgerHeader`] and optional
    /// state / transaction root `SHAMap`s.
    pub fn from_ledger_base(
        header: &LedgerHeader,
        state_map: Option<&SHAMap>,
        tx_map: Option<&SHAMap>,
        request_cookie: Option<u32>,
    ) -> Result<Self, OverlayError> {
        let mut nodes = Vec::with_capacity(3);
        nodes.push(TMLedgerNode {
            nodedata: header.encode_raw(false),
            nodeid: None,
            id: None,
            depth: None,
        });

        if header.account_hash != [0u8; 32] {
            if let Some(state) = state_map {
                let fat = state.get_node_fat(&SHAMapNodeID::root(), 0, false)?;
                if let Some((_, root_wire)) = fat.into_iter().next() {
                    nodes.push(TMLedgerNode {
                        nodedata: root_wire,
                        nodeid: None,
                        id: None,
                        depth: None,
                    });
                }
            }
        }

        if header.tx_hash != [0u8; 32] {
            if let Some(txs) = tx_map {
                let fat = txs.get_node_fat(&SHAMapNodeID::root(), 0, false)?;
                if let Some((_, root_wire)) = fat.into_iter().next() {
                    nodes.push(TMLedgerNode {
                        nodedata: root_wire,
                        nodeid: None,
                        id: None,
                        depth: None,
                    });
                }
            }
        }

        Ok(Self {
            ledger_hash: Hash256(header.hash),
            ledger_seq: header.ledger_seq,
            info_type: TMLedgerInfoType::LiBase,
            nodes,
            request_cookie,
            error: None,
        })
    }

    /// Decodes a `LiBase` [`TMLedgerData`] into `(LedgerHeader, optional_state_root_wire, optional_tx_root_wire)`.
    ///
    /// Verifies that the decoded header's `LWR\0` hash matches `self.ledger_hash` and `ledger_seq`.
    pub fn decode_base_header(&self) -> Result<DecodedBaseLedger<'_>, OverlayError> {
        if self.info_type != TMLedgerInfoType::LiBase {
            return Err(OverlayError::InvalidRequest(
                "decode_base_header requires LiBase TMLedgerData".to_owned(),
            ));
        }
        let first = self.nodes.first().ok_or_else(|| {
            OverlayError::InvalidRequest("LiBase TMLedgerData has no nodes".to_owned())
        })?;
        if first.nodeid.is_some() || first.id.is_some() || first.depth.is_some() {
            return Err(OverlayError::InvalidRequest(
                "LiBase header node must not carry SHAMapNodeID/depth".to_owned(),
            ));
        }
        let header = LedgerHeader::decode_raw(&first.nodedata, false)?;
        if header.hash != self.ledger_hash.0 {
            return Err(OverlayError::InvalidRequest(format!(
                "LiBase header hash mismatch: expected {}, computed {}",
                self.ledger_hash,
                Hash256(header.hash)
            )));
        }
        if header.ledger_seq != self.ledger_seq {
            return Err(OverlayError::InvalidRequest(format!(
                "LiBase ledger_seq mismatch: expected {}, got {}",
                self.ledger_seq, header.ledger_seq
            )));
        }

        let mut idx = 1usize;
        let state_root = if header.account_hash != [0u8; 32] {
            let s = self.nodes.get(idx).map(|n| n.nodedata.as_slice());
            if s.is_some() {
                idx += 1;
            }
            s
        } else {
            None
        };
        let tx_root = if header.tx_hash != [0u8; 32] {
            self.nodes.get(idx).map(|n| n.nodedata.as_slice())
        } else {
            None
        };

        Ok((header, state_root, tx_root))
    }

    /// Builds a `LiAsNode` / `LiTxNode` / `LiTsCandidate` [`TMLedgerData`] response
    /// by querying [`SHAMap::get_node_fat`] for each requested [`SHAMapNodeID`].
    pub fn from_shamap_nodes(
        ledger_hash: Hash256,
        ledger_seq: u32,
        info_type: TMLedgerInfoType,
        map: &SHAMap,
        node_ids: &[SHAMapNodeID],
        query_depth: u32,
        use_v2_3: bool,
    ) -> Result<Self, OverlayError> {
        if info_type == TMLedgerInfoType::LiBase {
            return Err(OverlayError::InvalidRequest(
                "use from_ledger_base for LiBase".to_owned(),
            ));
        }
        const MAX_LEDGER_DATA_REPLY_BYTES: usize = max_payload_len(MessageType::MtLedgerData);
        // Conservative upper bound on outer TMLedgerData header fields (ledger_hash,
        // ledger_seq, info_type, optional request_cookie, optional error <= 50 B).
        const OUTER_HEADER_OVERHEAD_BYTES: usize = 64;
        // Conservative upper bound on per-node Protobuf framing (outer field-4 tag/len,
        // inner nodedata tag/len, and nodeid/id/depth tag/len <= 14 B beyond 33-B nodeid).
        const PER_NODE_PROTO_OVERHEAD_BYTES: usize = 16;
        let fat_leaves = info_type != TMLedgerInfoType::LiTsCandidate;
        let depth = query_depth.min(MAX_QUERY_DEPTH);
        let mut nodes = Vec::new();
        let mut seen = HashSet::new();
        let mut seen_wanted = HashSet::new();
        let mut total_bytes: usize = OUTER_HEADER_OVERHEAD_BYTES;

        'outer: for wanted in node_ids {
            if !seen_wanted.insert(wanted.to_bytes()) {
                continue;
            }
            if seen_wanted.len() > SOFT_MAX_REPLY_NODES {
                break;
            }
            let fat = map.get_node_fat(wanted, depth, fat_leaves)?;
            for (id, wire_bytes) in fat {
                if seen.insert(id.to_bytes()) {
                    let node_len = wire_bytes
                        .len()
                        .saturating_add(33 + PER_NODE_PROTO_OVERHEAD_BYTES);
                    if !nodes.is_empty()
                        && total_bytes.saturating_add(node_len) > MAX_LEDGER_DATA_REPLY_BYTES
                    {
                        break 'outer;
                    }
                    total_bytes = total_bytes.saturating_add(node_len);
                    nodes.push(TMLedgerNode::from_shamap_node(&id, wire_bytes, use_v2_3));
                    if nodes.len() >= SOFT_MAX_REPLY_NODES {
                        break 'outer;
                    }
                }
            }
        }

        Ok(Self {
            ledger_hash,
            ledger_seq,
            info_type,
            nodes,
            request_cookie: None,
            error: None,
        })
    }

    /// Attaches an optional 32-bit `request_cookie` to this [`TMLedgerData`].
    #[must_use]
    pub const fn with_request_cookie(mut self, request_cookie: Option<u32>) -> Self {
        self.request_cookie = request_cookie;
        self
    }

    /// Hydrates a syncing [`SHAMap`] with all tree nodes carried in `self.nodes`.
    ///
    /// Returns the number of nodes applied.
    pub fn apply_to_shamap(&self, map: &mut SHAMap) -> Result<usize, OverlayError> {
        let mut resolved = Vec::with_capacity(self.nodes.len());
        for node in &self.nodes {
            let id = node.resolve_node_id()?.ok_or_else(|| {
                OverlayError::InvalidRequest(
                    "SHAMap node missing nodeid/id/depth reference".to_owned(),
                )
            })?;
            resolved.push((id, node.nodedata.as_slice()));
        }
        // Sort ascending by depth so root (0) and parent inner nodes always install
        // before their children, and skip already-installed/duplicate nodes so hedged
        // replies from multiple peers merge cleanly instead of aborting the packet.
        resolved.sort_by_key(|(id, _)| id.depth());
        let mut applied = 0usize;
        for (id, data) in resolved {
            let res = if id.is_root() {
                if map.is_empty() {
                    map.add_root_node_wire(data)
                } else {
                    continue;
                }
            } else {
                map.add_known_node_wire(&id, data)
            };
            if res.is_ok() {
                applied += 1;
            }
        }
        Ok(applied)
    }
}

impl ProtoMessage for TMLedgerData {
    const MESSAGE_TYPE: MessageType = MessageType::MtLedgerData;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_bytes(1, self.ledger_hash.as_bytes());
        writer.write_varint_u32(2, self.ledger_seq);
        writer.write_varint_u32(3, self.info_type as u32);
        for node in &self.nodes {
            writer.write_message(4, |sub| node.encode_proto(sub));
        }
        if let Some(cookie) = self.request_cookie {
            writer.write_varint_u32(5, cookie);
        }
        if let Some(err) = self.error {
            writer.write_varint_u32(6, err as u32);
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut ledger_hash = None;
        let mut ledger_seq = None;
        let mut info_type = None;
        let mut nodes = Vec::new();
        let mut request_cookie = None;
        let mut error = None;

        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => {
                    ledger_hash = Some(decode_hash256(reader.read_bytes(wt)?, "ledgerHash")?);
                }
                2 => ledger_seq = Some(reader.read_varint_u32(wt)?),
                3 => info_type = Some(TMLedgerInfoType::try_from(reader.read_varint_u32(wt)?)?),
                4 => {
                    check_repeated_cap(nodes.len(), HARD_MAX_REPLY_NODES, "nodes")?;
                    let sub = reader.read_bytes(wt)?;
                    nodes.push(TMLedgerNode::decode_proto(sub)?);
                }
                5 => request_cookie = Some(reader.read_varint_u32(wt)?),
                6 => error = Some(TMReplyError::try_from(reader.read_varint_u32(wt)?)?),
                _ => reader.skip_field(wt)?,
            }
        }

        Ok(Self {
            ledger_hash: ledger_hash.ok_or_else(|| missing_field("TMLedgerData", "ledgerHash"))?,
            ledger_seq: ledger_seq.ok_or_else(|| missing_field("TMLedgerData", "ledgerSeq"))?,
            info_type: info_type.ok_or_else(|| missing_field("TMLedgerData", "type"))?,
            nodes,
            request_cookie,
            error,
        })
    }
}

/// Single validator manifest (`TMManifest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMManifest {
    /// Serialized `STObject` manifest (`field 1`).
    pub stobject: Vec<u8>,
}

impl TMManifest {
    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_bytes(1, &self.stobject);
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut stobject = None;
        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => stobject = Some(reader.read_bytes(wt)?.to_vec()),
                _ => reader.skip_field(wt)?,
            }
        }
        Ok(Self {
            stobject: stobject.ok_or_else(|| missing_field("TMManifest", "stobject"))?,
        })
    }
}

/// Validator manifest list (`mtMANIFESTS = 2`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMManifests {
    /// Manifest entries (`field 1`).
    pub list: Vec<TMManifest>,
    /// Deprecated history flag (`field 2`).
    pub history: Option<bool>,
}

impl ProtoMessage for TMManifests {
    const MESSAGE_TYPE: MessageType = MessageType::MtManifests;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        for item in &self.list {
            writer.write_message(1, |sub| item.encode_proto(sub));
        }
        if let Some(history) = self.history {
            writer.write_bool(2, history);
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut list = Vec::new();
        let mut history = None;
        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => {
                    check_repeated_cap(list.len(), MAX_PROTO_META_ITEMS, "manifests")?;
                    let sub = reader.read_bytes(wt)?;
                    list.push(TMManifest::decode_proto(sub)?);
                }
                2 => history = Some(reader.read_bool(wt)?),
                _ => reader.skip_field(wt)?,
            }
        }
        Ok(Self { list, history })
    }
}

/// Peer endpoint announcement entry (`TMEndpoints.TMEndpointv2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMEndpointV2 {
    /// Endpoint address string (`"ip:port"` or `"ip"`, `field 1`).
    pub endpoint: String,
    /// Hop distance (`field 2`).
    pub hops: u32,
}

impl TMEndpointV2 {
    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_string(1, &self.endpoint);
        writer.write_varint_u32(2, self.hops);
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut endpoint = None;
        let mut hops = None;
        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => endpoint = Some(reader.read_string(wt)?.to_owned()),
                2 => hops = Some(reader.read_varint_u32(wt)?),
                _ => reader.skip_field(wt)?,
            }
        }
        Ok(Self {
            endpoint: endpoint.ok_or_else(|| missing_field("TMEndpointv2", "endpoint"))?,
            hops: hops.ok_or_else(|| missing_field("TMEndpointv2", "hops"))?,
        })
    }
}

/// Peer endpoint list (`mtENDPOINTS = 15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMEndpoints {
    /// Endpoints protocol version (`field 1`, `2` in `rippled`).
    pub version: u32,
    /// Endpoint entries (`field 3`; field 2 is reserved).
    pub endpoints_v2: Vec<TMEndpointV2>,
}

impl ProtoMessage for TMEndpoints {
    const MESSAGE_TYPE: MessageType = MessageType::MtEndpoints;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_varint_u32(1, self.version);
        for ep in &self.endpoints_v2 {
            writer.write_message(3, |sub| ep.encode_proto(sub));
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut version = None;
        let mut endpoints_v2 = Vec::new();
        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => version = Some(reader.read_varint_u32(wt)?),
                3 => {
                    check_repeated_cap(endpoints_v2.len(), MAX_PROTO_META_ITEMS, "endpoints_v2")?;
                    let sub = reader.read_bytes(wt)?;
                    endpoints_v2.push(TMEndpointV2::decode_proto(sub)?);
                }
                _ => reader.skip_field(wt)?,
            }
        }
        Ok(Self {
            version: version.ok_or_else(|| missing_field("TMEndpoints", "version"))?,
            endpoints_v2,
        })
    }
}

/// Transaction-set availability status (`TMHaveTransactionSet.TxSetStatus`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TxSetStatus {
    /// Peer already has this transaction set (`tsHAVE = 1`).
    TsHave = 1,
    /// Peer can fetch this transaction set (`tsCAN_GET = 2`).
    TsCanGet = 2,
    /// Peer needs this transaction set (`tsNEED = 3`).
    TsNeed = 3,
}

impl TryFrom<u32> for TxSetStatus {
    type Error = OverlayError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::TsHave),
            2 => Ok(Self::TsCanGet),
            3 => Ok(Self::TsNeed),
            other => Err(OverlayError::Protobuf(format!(
                "invalid TxSetStatus {other}"
            ))),
        }
    }
}

/// Transaction-set availability announcement (`mtHAVE_SET = 35`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMHaveTransactionSet {
    /// Availability status (`field 1`).
    pub status: TxSetStatus,
    /// Transaction-set SHAMap root hash (`field 2`, 32 bytes).
    pub hash: Hash256,
}

impl ProtoMessage for TMHaveTransactionSet {
    const MESSAGE_TYPE: MessageType = MessageType::MtHaveSet;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_varint_u32(1, self.status as u32);
        writer.write_bytes(2, self.hash.as_bytes());
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut status = None;
        let mut hash = None;
        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => status = Some(TxSetStatus::try_from(reader.read_varint_u32(wt)?)?),
                2 => hash = Some(decode_hash256(reader.read_bytes(wt)?, "hash")?),
                _ => reader.skip_field(wt)?,
            }
        }
        Ok(Self {
            status: status.ok_or_else(|| missing_field("TMHaveTransactionSet", "status"))?,
            hash: hash.ok_or_else(|| missing_field("TMHaveTransactionSet", "hash"))?,
        })
    }
}

/// Cluster peer load entry (`TMClusterNode`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMClusterNode {
    /// Base58 node public key (`field 1`).
    pub public_key: String,
    /// Report timestamp in Ripple epoch seconds (`field 2`).
    pub report_time: u32,
    /// Reported load fee (`field 3`).
    pub node_load: u32,
    /// Optional human-readable node name (`field 4`).
    pub node_name: Option<String>,
    /// Optional node address (`field 5`).
    pub address: Option<String>,
}

impl TMClusterNode {
    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_string(1, &self.public_key);
        writer.write_varint_u32(2, self.report_time);
        writer.write_varint_u32(3, self.node_load);
        if let Some(name) = &self.node_name {
            writer.write_string(4, name);
        }
        if let Some(addr) = &self.address {
            writer.write_string(5, addr);
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut public_key = None;
        let mut report_time = None;
        let mut node_load = None;
        let mut node_name = None;
        let mut address = None;

        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => public_key = Some(reader.read_string(wt)?.to_owned()),
                2 => report_time = Some(reader.read_varint_u32(wt)?),
                3 => node_load = Some(reader.read_varint_u32(wt)?),
                4 => node_name = Some(reader.read_string(wt)?.to_owned()),
                5 => address = Some(reader.read_string(wt)?.to_owned()),
                _ => reader.skip_field(wt)?,
            }
        }

        Ok(Self {
            public_key: public_key.ok_or_else(|| missing_field("TMClusterNode", "publicKey"))?,
            report_time: report_time.ok_or_else(|| missing_field("TMClusterNode", "reportTime"))?,
            node_load: node_load.ok_or_else(|| missing_field("TMClusterNode", "nodeLoad"))?,
            node_name,
            address,
        })
    }
}

/// Cluster load source entry (`TMLoadSource`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMLoadSource {
    /// Load source name (`field 1`).
    pub name: String,
    /// Load cost (`field 2`).
    pub cost: u32,
    /// Optional event count (`field 3`).
    pub count: Option<u32>,
}

impl TMLoadSource {
    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_string(1, &self.name);
        writer.write_varint_u32(2, self.cost);
        if let Some(count) = self.count {
            writer.write_varint_u32(3, count);
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut name = None;
        let mut cost = None;
        let mut count = None;

        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => name = Some(reader.read_string(wt)?.to_owned()),
                2 => cost = Some(reader.read_varint_u32(wt)?),
                3 => count = Some(reader.read_varint_u32(wt)?),
                _ => reader.skip_field(wt)?,
            }
        }

        Ok(Self {
            name: name.ok_or_else(|| missing_field("TMLoadSource", "name"))?,
            cost: cost.ok_or_else(|| missing_field("TMLoadSource", "cost"))?,
            count,
        })
    }
}

/// Cluster status message (`mtCLUSTER = 5`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMCluster {
    /// Cluster nodes (`field 1`).
    pub cluster_nodes: Vec<TMClusterNode>,
    /// Load sources (`field 2`).
    pub load_sources: Vec<TMLoadSource>,
}

impl ProtoMessage for TMCluster {
    const MESSAGE_TYPE: MessageType = MessageType::MtCluster;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        for node in &self.cluster_nodes {
            writer.write_message(1, |sub| node.encode_proto(sub));
        }
        for src in &self.load_sources {
            writer.write_message(2, |sub| src.encode_proto(sub));
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut cluster_nodes = Vec::new();
        let mut load_sources = Vec::new();
        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => {
                    check_repeated_cap(cluster_nodes.len(), MAX_PROTO_META_ITEMS, "clusterNodes")?;
                    let sub = reader.read_bytes(wt)?;
                    cluster_nodes.push(TMClusterNode::decode_proto(sub)?);
                }
                2 => {
                    check_repeated_cap(load_sources.len(), MAX_PROTO_META_ITEMS, "loadSources")?;
                    let sub = reader.read_bytes(wt)?;
                    load_sources.push(TMLoadSource::decode_proto(sub)?);
                }
                _ => reader.skip_field(wt)?,
            }
        }
        Ok(Self {
            cluster_nodes,
            load_sources,
        })
    }
}

/// Object category in [`TMGetObjectByHash`].
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ObjectType {
    /// Unknown (`otUNKNOWN = 0`).
    OtUnknown = 0,
    /// Ledger (`otLEDGER = 1`).
    OtLedger = 1,
    /// Transaction (`otTRANSACTION = 2`).
    OtTransaction = 2,
    /// Transaction SHAMap node (`otTRANSACTION_NODE = 3`).
    OtTransactionNode = 3,
    /// Account state SHAMap node (`otSTATE_NODE = 4`).
    OtStateNode = 4,
    /// Content-addressed object (`otCAS_OBJECT = 5`).
    OtCasObject = 5,
    /// Fetch pack (`otFETCH_PACK = 6`).
    OtFetchPack = 6,
    /// Batched transactions (`otTRANSACTIONS = 7`).
    OtTransactions = 7,
}

impl TryFrom<u32> for ObjectType {
    type Error = OverlayError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::OtUnknown),
            1 => Ok(Self::OtLedger),
            2 => Ok(Self::OtTransaction),
            3 => Ok(Self::OtTransactionNode),
            4 => Ok(Self::OtStateNode),
            5 => Ok(Self::OtCasObject),
            6 => Ok(Self::OtFetchPack),
            7 => Ok(Self::OtTransactions),
            other => Err(OverlayError::Protobuf(format!(
                "invalid ObjectType {other}"
            ))),
        }
    }
}

/// Indexed object entry inside [`TMGetObjectByHash`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMIndexedObject {
    /// Object hash (`field 1`, 32 bytes).
    pub hash: Option<Hash256>,
    /// SHAMap node ID bytes (`field 2`).
    pub node_id: Option<Vec<u8>>,
    /// Ledger entry index (`field 3`, 32 bytes).
    pub index: Option<Hash256>,
    /// Object payload bytes (`field 4`).
    pub data: Option<Vec<u8>>,
    /// Ledger sequence (`field 5`).
    pub ledger_seq: Option<u32>,
}

impl TMIndexedObject {
    fn encode_proto(&self, writer: &mut ProtoWriter) {
        if let Some(hash) = self.hash {
            writer.write_bytes(1, hash.as_bytes());
        }
        if let Some(node_id) = &self.node_id {
            writer.write_bytes(2, node_id);
        }
        if let Some(index) = self.index {
            writer.write_bytes(3, index.as_bytes());
        }
        if let Some(data) = &self.data {
            writer.write_bytes(4, data);
        }
        if let Some(seq) = self.ledger_seq {
            writer.write_varint_u32(5, seq);
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut obj = Self::default();
        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => obj.hash = Some(decode_hash256(reader.read_bytes(wt)?, "hash")?),
                2 => obj.node_id = Some(reader.read_bytes(wt)?.to_vec()),
                3 => obj.index = Some(decode_hash256(reader.read_bytes(wt)?, "index")?),
                4 => obj.data = Some(reader.read_bytes(wt)?.to_vec()),
                5 => obj.ledger_seq = Some(reader.read_varint_u32(wt)?),
                _ => reader.skip_field(wt)?,
            }
        }
        Ok(obj)
    }
}

/// Object request/reply by hash (`mtGET_OBJECTS = 42`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMGetObjectByHash {
    /// Requested/returned object category (`field 1`).
    pub object_type: ObjectType,
    /// `true` if request, `false` if response (`field 2`).
    pub query: bool,
    /// Optional ledger hash (`field 4`, 32 bytes; field 3 is reserved).
    pub ledger_hash: Option<Hash256>,
    /// Whether to include neighboring nodes (`field 5`).
    pub fat: Option<bool>,
    /// Objects (`field 6`).
    pub objects: Vec<TMIndexedObject>,
}

impl ProtoMessage for TMGetObjectByHash {
    const MESSAGE_TYPE: MessageType = MessageType::MtGetObjects;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_varint_u32(1, self.object_type as u32);
        writer.write_bool(2, self.query);
        if let Some(hash) = self.ledger_hash {
            writer.write_bytes(4, hash.as_bytes());
        }
        if let Some(fat) = self.fat {
            writer.write_bool(5, fat);
        }
        for obj in &self.objects {
            writer.write_message(6, |sub| obj.encode_proto(sub));
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut object_type = None;
        let mut query = None;
        let mut ledger_hash = None;
        let mut fat = None;
        let mut objects = Vec::new();

        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => object_type = Some(ObjectType::try_from(reader.read_varint_u32(wt)?)?),
                2 => query = Some(reader.read_bool(wt)?),
                4 => ledger_hash = Some(decode_hash256(reader.read_bytes(wt)?, "ledgerHash")?),
                5 => fat = Some(reader.read_bool(wt)?),
                6 => {
                    check_repeated_cap(objects.len(), MAX_PROTO_OBJECTS, "objects")?;
                    let sub = reader.read_bytes(wt)?;
                    objects.push(TMIndexedObject::decode_proto(sub)?);
                }
                _ => reader.skip_field(wt)?,
            }
        }

        Ok(Self {
            object_type: object_type.ok_or_else(|| missing_field("TMGetObjectByHash", "type"))?,
            query: query.ok_or_else(|| missing_field("TMGetObjectByHash", "query"))?,
            ledger_hash,
            fat,
            objects,
        })
    }
}

/// Validator relay squelch message (`mtSQUELCH = 55`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMSquelch {
    /// `true` to squelch, `false` to unsquelch (`field 1`).
    pub squelch: bool,
    /// Validator public key bytes (`field 2`).
    pub validator_pub_key: Vec<u8>,
    /// Squelch duration in seconds (`field 3`).
    pub squelch_duration: Option<u32>,
}

impl ProtoMessage for TMSquelch {
    const MESSAGE_TYPE: MessageType = MessageType::MtSquelch;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_bool(1, self.squelch);
        writer.write_bytes(2, &self.validator_pub_key);
        if let Some(duration) = self.squelch_duration {
            writer.write_varint_u32(3, duration);
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut squelch = None;
        let mut validator_pub_key = None;
        let mut squelch_duration = None;

        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => squelch = Some(reader.read_bool(wt)?),
                2 => validator_pub_key = Some(reader.read_bytes(wt)?.to_vec()),
                3 => squelch_duration = Some(reader.read_varint_u32(wt)?),
                _ => reader.skip_field(wt)?,
            }
        }

        Ok(Self {
            squelch: squelch.ok_or_else(|| missing_field("TMSquelch", "squelch"))?,
            validator_pub_key: validator_pub_key
                .ok_or_else(|| missing_field("TMSquelch", "validatorPubKey"))?,
            squelch_duration,
        })
    }
}

/// Validator list blob entry (`ValidatorBlobInfo`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorBlobInfo {
    /// Optional validator list publisher manifest (`field 1`).
    pub manifest: Option<Vec<u8>>,
    /// Validator list JSON blob (`field 2`).
    pub blob: Vec<u8>,
    /// Publisher signature (`field 3`).
    pub signature: Vec<u8>,
}

impl ValidatorBlobInfo {
    fn encode_proto(&self, writer: &mut ProtoWriter) {
        if let Some(manifest) = &self.manifest {
            writer.write_bytes(1, manifest);
        }
        writer.write_bytes(2, &self.blob);
        writer.write_bytes(3, &self.signature);
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut manifest = None;
        let mut blob = None;
        let mut signature = None;

        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => manifest = Some(reader.read_bytes(wt)?.to_vec()),
                2 => blob = Some(reader.read_bytes(wt)?.to_vec()),
                3 => signature = Some(reader.read_bytes(wt)?.to_vec()),
                _ => reader.skip_field(wt)?,
            }
        }

        Ok(Self {
            manifest,
            blob: blob.ok_or_else(|| missing_field("ValidatorBlobInfo", "blob"))?,
            signature: signature.ok_or_else(|| missing_field("ValidatorBlobInfo", "signature"))?,
        })
    }
}

/// Validator list collection (`mtVALIDATOR_LIST_COLLECTION = 56`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMValidatorListCollection {
    /// Collection format version (`field 1`).
    pub version: u32,
    /// Publisher manifest (`field 2`).
    pub manifest: Vec<u8>,
    /// Validator list blobs (`field 3`).
    pub blobs: Vec<ValidatorBlobInfo>,
}

impl ProtoMessage for TMValidatorListCollection {
    const MESSAGE_TYPE: MessageType = MessageType::MtValidatorListCollection;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_varint_u32(1, self.version);
        writer.write_bytes(2, &self.manifest);
        for blob in &self.blobs {
            writer.write_message(3, |sub| blob.encode_proto(sub));
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut version = None;
        let mut manifest = None;
        let mut blobs = Vec::new();

        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => version = Some(reader.read_varint_u32(wt)?),
                2 => manifest = Some(reader.read_bytes(wt)?.to_vec()),
                3 => {
                    check_repeated_cap(blobs.len(), MAX_PROTO_META_ITEMS, "blobs")?;
                    let sub = reader.read_bytes(wt)?;
                    blobs.push(ValidatorBlobInfo::decode_proto(sub)?);
                }
                _ => reader.skip_field(wt)?,
            }
        }

        Ok(Self {
            version: version
                .ok_or_else(|| missing_field("TMValidatorListCollection", "version"))?,
            manifest: manifest
                .ok_or_else(|| missing_field("TMValidatorListCollection", "manifest"))?,
            blobs,
        })
    }
}

/// SHAMap tree kind for proof path requests (`TMLedgerMapType`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TMLedgerMapType {
    /// Transaction tree (`lmTRANSACTION = 1`).
    LmTransaction = 1,
    /// Account state tree (`lmACCOUNT_STATE = 2`).
    LmAccountState = 2,
}

impl TryFrom<u32> for TMLedgerMapType {
    type Error = OverlayError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::LmTransaction),
            2 => Ok(Self::LmAccountState),
            other => Err(OverlayError::Protobuf(format!(
                "invalid TMLedgerMapType {other}"
            ))),
        }
    }
}

/// Merkle proof path request (`mtPROOF_PATH_REQ = 57`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMProofPathRequest {
    /// Target 32-byte key (`field 1`).
    pub key: Hash256,
    /// Target ledger hash (`field 2`, 32 bytes).
    pub ledger_hash: Hash256,
    /// SHAMap kind (`field 3`).
    pub map_type: TMLedgerMapType,
}

impl ProtoMessage for TMProofPathRequest {
    const MESSAGE_TYPE: MessageType = MessageType::MtProofPathReq;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_bytes(1, self.key.as_bytes());
        writer.write_bytes(2, self.ledger_hash.as_bytes());
        writer.write_varint_u32(3, self.map_type as u32);
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut key = None;
        let mut ledger_hash = None;
        let mut map_type = None;

        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => key = Some(decode_hash256(reader.read_bytes(wt)?, "key")?),
                2 => ledger_hash = Some(decode_hash256(reader.read_bytes(wt)?, "ledgerHash")?),
                3 => map_type = Some(TMLedgerMapType::try_from(reader.read_varint_u32(wt)?)?),
                _ => reader.skip_field(wt)?,
            }
        }

        Ok(Self {
            key: key.ok_or_else(|| missing_field("TMProofPathRequest", "key"))?,
            ledger_hash: ledger_hash
                .ok_or_else(|| missing_field("TMProofPathRequest", "ledgerHash"))?,
            map_type: map_type.ok_or_else(|| missing_field("TMProofPathRequest", "type"))?,
        })
    }
}

/// Merkle proof path response (`mtPROOF_PATH_RESPONSE = 58`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMProofPathResponse {
    /// Target 32-byte key (`field 1`).
    pub key: Hash256,
    /// Target ledger hash (`field 2`, 32 bytes).
    pub ledger_hash: Hash256,
    /// SHAMap kind (`field 3`).
    pub map_type: TMLedgerMapType,
    /// Optional raw ledger header (`field 4`).
    pub ledger_header: Option<Vec<u8>>,
    /// Serialized proof path nodes (`field 5`).
    pub path: Vec<Vec<u8>>,
    /// Optional reply error (`field 6`).
    pub error: Option<TMReplyError>,
}

impl ProtoMessage for TMProofPathResponse {
    const MESSAGE_TYPE: MessageType = MessageType::MtProofPathResponse;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_bytes(1, self.key.as_bytes());
        writer.write_bytes(2, self.ledger_hash.as_bytes());
        writer.write_varint_u32(3, self.map_type as u32);
        if let Some(hdr) = &self.ledger_header {
            writer.write_bytes(4, hdr);
        }
        for node in &self.path {
            writer.write_bytes(5, node);
        }
        if let Some(err) = self.error {
            writer.write_varint_u32(6, err as u32);
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut key = None;
        let mut ledger_hash = None;
        let mut map_type = None;
        let mut ledger_header = None;
        let mut path = Vec::new();
        let mut error = None;

        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => key = Some(decode_hash256(reader.read_bytes(wt)?, "key")?),
                2 => ledger_hash = Some(decode_hash256(reader.read_bytes(wt)?, "ledgerHash")?),
                3 => map_type = Some(TMLedgerMapType::try_from(reader.read_varint_u32(wt)?)?),
                4 => ledger_header = Some(reader.read_bytes(wt)?.to_vec()),
                5 => {
                    check_repeated_cap(path.len(), MAX_PROTO_PROOF_PATH, "path")?;
                    path.push(reader.read_bytes(wt)?.to_vec());
                }
                6 => error = Some(TMReplyError::try_from(reader.read_varint_u32(wt)?)?),
                _ => reader.skip_field(wt)?,
            }
        }

        Ok(Self {
            key: key.ok_or_else(|| missing_field("TMProofPathResponse", "key"))?,
            ledger_hash: ledger_hash
                .ok_or_else(|| missing_field("TMProofPathResponse", "ledgerHash"))?,
            map_type: map_type.ok_or_else(|| missing_field("TMProofPathResponse", "type"))?,
            ledger_header,
            path,
            error,
        })
    }
}

/// Ledger replay delta request (`mtREPLAY_DELTA_REQ = 59`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMReplayDeltaRequest {
    /// Target ledger hash (`field 1`, 32 bytes).
    pub ledger_hash: Hash256,
}

impl ProtoMessage for TMReplayDeltaRequest {
    const MESSAGE_TYPE: MessageType = MessageType::MtReplayDeltaReq;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_bytes(1, self.ledger_hash.as_bytes());
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut ledger_hash = None;
        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => ledger_hash = Some(decode_hash256(reader.read_bytes(wt)?, "ledgerHash")?),
                _ => reader.skip_field(wt)?,
            }
        }
        Ok(Self {
            ledger_hash: ledger_hash
                .ok_or_else(|| missing_field("TMReplayDeltaRequest", "ledgerHash"))?,
        })
    }
}

/// Ledger replay delta response (`mtREPLAY_DELTA_RESPONSE = 60`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMReplayDeltaResponse {
    /// Target ledger hash (`field 1`, 32 bytes).
    pub ledger_hash: Hash256,
    /// Optional raw ledger header (`field 2`).
    pub ledger_header: Option<Vec<u8>>,
    /// Serialized transactions (`field 3`).
    pub transactions: Vec<Vec<u8>>,
    /// Optional reply error (`field 4`).
    pub error: Option<TMReplyError>,
}

impl ProtoMessage for TMReplayDeltaResponse {
    const MESSAGE_TYPE: MessageType = MessageType::MtReplayDeltaResponse;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        writer.write_bytes(1, self.ledger_hash.as_bytes());
        if let Some(hdr) = &self.ledger_header {
            writer.write_bytes(2, hdr);
        }
        for tx in &self.transactions {
            writer.write_bytes(3, tx);
        }
        if let Some(err) = self.error {
            writer.write_varint_u32(4, err as u32);
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut ledger_hash = None;
        let mut ledger_header = None;
        let mut transactions = Vec::new();
        let mut error = None;

        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => ledger_hash = Some(decode_hash256(reader.read_bytes(wt)?, "ledgerHash")?),
                2 => ledger_header = Some(reader.read_bytes(wt)?.to_vec()),
                3 => {
                    check_repeated_cap(transactions.len(), MAX_PROTO_TXS, "transactions")?;
                    transactions.push(reader.read_bytes(wt)?.to_vec());
                }
                4 => error = Some(TMReplyError::try_from(reader.read_varint_u32(wt)?)?),
                _ => reader.skip_field(wt)?,
            }
        }

        Ok(Self {
            ledger_hash: ledger_hash
                .ok_or_else(|| missing_field("TMReplayDeltaResponse", "ledgerHash"))?,
            ledger_header,
            transactions,
            error,
        })
    }
}

/// Transaction hash availability announcement (`mtHAVE_TRANSACTIONS = 63`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMHaveTransactions {
    /// Transaction hashes (`field 1`, 32 bytes each).
    pub hashes: Vec<Hash256>,
}

impl ProtoMessage for TMHaveTransactions {
    const MESSAGE_TYPE: MessageType = MessageType::MtHaveTransactions;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        for hash in &self.hashes {
            writer.write_bytes(1, hash.as_bytes());
        }
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let mut reader = ProtoReader::new(bytes);
        let mut hashes = Vec::new();
        while let Some((field, wt)) = reader.read_tag()? {
            match field {
                1 => {
                    check_repeated_cap(hashes.len(), MAX_PROTO_TXS, "hashes")?;
                    hashes.push(decode_hash256(reader.read_bytes(wt)?, "hashes")?);
                }
                _ => reader.skip_field(wt)?,
            }
        }
        Ok(Self { hashes })
    }
}

/// Maximum short transaction IDs permitted in a single [`TMHaveShortTxs`] message.
pub const MAX_HAVE_SHORT_TXS: usize = 512;

/// Maximum short transaction IDs permitted in a single [`TMGetShortTxs`] message.
pub const MAX_GET_SHORT_TXS: usize = 256;

fn encode_packed_short_ids(writer: &mut ProtoWriter, short_ids: &[u64]) {
    if short_ids.is_empty() {
        return;
    }
    let mut buf = Vec::with_capacity(short_ids.len() * 8);
    for &id in short_ids {
        buf.extend_from_slice(&id.to_le_bytes());
    }
    writer.write_bytes(1, &buf);
}

fn decode_packed_short_ids(
    bytes: &[u8],
    max_ids: usize,
    msg_name: &'static str,
) -> Result<Vec<u64>, OverlayError> {
    let mut reader = ProtoReader::new(bytes);
    let mut short_ids = Vec::new();
    while let Some((field, wt)) = reader.read_tag()? {
        match field {
            1 => {
                let raw = reader.read_bytes(wt)?;
                if !raw.len().is_multiple_of(8) {
                    return Err(OverlayError::Protobuf(format!(
                        "{msg_name}.short_ids payload length {} is not a multiple of 8",
                        raw.len()
                    )));
                }
                let count = raw.len() / 8;
                if short_ids.len().saturating_add(count) > max_ids {
                    return Err(OverlayError::Protobuf(format!(
                        "{msg_name}.short_ids exceeds maximum of {max_ids} entries"
                    )));
                }
                short_ids.reserve(count);
                for &arr in raw.as_chunks::<8>().0 {
                    short_ids.push(u64::from_le_bytes(arr));
                }
            }
            _ => reader.skip_field(wt)?,
        }
    }
    Ok(short_ids)
}

/// Compact salted short-ID transaction availability (`mtHAVE_SHORT_TXS = 65`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMHaveShortTxs {
    /// Packed 64-bit little-endian salted short transaction IDs (`field 1`, max 512).
    pub short_ids: Vec<u64>,
}

impl ProtoMessage for TMHaveShortTxs {
    const MESSAGE_TYPE: MessageType = MessageType::MtHaveShortTxs;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        encode_packed_short_ids(writer, &self.short_ids);
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let short_ids = decode_packed_short_ids(bytes, MAX_HAVE_SHORT_TXS, "TMHaveShortTxs")?;
        Ok(Self { short_ids })
    }
}

/// Compact salted short-ID transaction pull request (`mtGET_SHORT_TXS = 66`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TMGetShortTxs {
    /// Packed 64-bit little-endian salted short transaction IDs (`field 1`, max 256).
    pub short_ids: Vec<u64>,
}

impl ProtoMessage for TMGetShortTxs {
    const MESSAGE_TYPE: MessageType = MessageType::MtGetShortTxs;

    fn encode_proto(&self, writer: &mut ProtoWriter) {
        encode_packed_short_ids(writer, &self.short_ids);
    }

    fn decode_proto(bytes: &[u8]) -> Result<Self, OverlayError> {
        let short_ids = decode_packed_short_ids(bytes, MAX_GET_SHORT_TXS, "TMGetShortTxs")?;
        Ok(Self { short_ids })
    }
}

/// Unified typed peer overlay message enum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerMessage {
    /// Legacy `mtHELLO` (`1`) opaque payload.
    Hello(Vec<u8>),
    /// Validator manifests (`2`).
    Manifests(TMManifests),
    /// Keepalive ping/pong (`3`).
    Ping(TMPing),
    /// Cluster status (`5`).
    Cluster(TMCluster),
    /// Peer endpoints (`15`).
    Endpoints(TMEndpoints),
    /// Single transaction (`30`).
    Transaction(TMTransaction),
    /// Ledger request (`31`).
    GetLedger(TMGetLedger),
    /// Ledger data response (`32`).
    LedgerData(TMLedgerData),
    /// Consensus proposal (`33`).
    ProposeSet(TMProposeSet),
    /// Peer status update (`34`).
    StatusChange(TMStatusChange),
    /// Transaction-set availability (`35`).
    HaveTransactionSet(TMHaveTransactionSet),
    /// Consensus validation (`41`).
    Validation(TMValidation),
    /// Object request/reply (`42`).
    GetObjectByHash(TMGetObjectByHash),
    /// Relay squelch (`55`).
    Squelch(TMSquelch),
    /// Validator list collection (`56`).
    ValidatorListCollection(TMValidatorListCollection),
    /// Proof path request (`57`).
    ProofPathRequest(TMProofPathRequest),
    /// Proof path response (`58`).
    ProofPathResponse(TMProofPathResponse),
    /// Replay delta request (`59`).
    ReplayDeltaRequest(TMReplayDeltaRequest),
    /// Replay delta response (`60`).
    ReplayDeltaResponse(TMReplayDeltaResponse),
    /// Transaction hashes availability (`63`).
    HaveTransactions(TMHaveTransactions),
    /// Batched transactions (`64`).
    Transactions(TMTransactions),
    /// Compact short-ID transaction availability (`65`).
    HaveShortTxs(TMHaveShortTxs),
    /// Compact short-ID transaction pull request (`66`).
    GetShortTxs(TMGetShortTxs),
    /// Unrecognized protocol message type preserved for forward compatibility.
    Unknown {
        /// Numeric wire message type.
        message_type: u16,
        /// Raw payload bytes.
        payload: Vec<u8>,
    },
}

impl PeerMessage {
    /// Returns the wire [`MessageType`] corresponding to this variant.
    #[must_use]
    pub const fn message_type(&self) -> MessageType {
        match self {
            Self::Hello(_) => MessageType::MtHello,
            Self::Manifests(_) => MessageType::MtManifests,
            Self::Ping(_) => MessageType::MtPing,
            Self::Cluster(_) => MessageType::MtCluster,
            Self::Endpoints(_) => MessageType::MtEndpoints,
            Self::Transaction(_) => MessageType::MtTransaction,
            Self::GetLedger(_) => MessageType::MtGetLedger,
            Self::LedgerData(_) => MessageType::MtLedgerData,
            Self::ProposeSet(_) => MessageType::MtProposeLedger,
            Self::StatusChange(_) => MessageType::MtStatusChange,
            Self::HaveTransactionSet(_) => MessageType::MtHaveSet,
            Self::Validation(_) => MessageType::MtValidation,
            Self::GetObjectByHash(_) => MessageType::MtGetObjects,
            Self::Squelch(_) => MessageType::MtSquelch,
            Self::ValidatorListCollection(_) => MessageType::MtValidatorListCollection,
            Self::ProofPathRequest(_) => MessageType::MtProofPathReq,
            Self::ProofPathResponse(_) => MessageType::MtProofPathResponse,
            Self::ReplayDeltaRequest(_) => MessageType::MtReplayDeltaReq,
            Self::ReplayDeltaResponse(_) => MessageType::MtReplayDeltaResponse,
            Self::HaveTransactions(_) => MessageType::MtHaveTransactions,
            Self::Transactions(_) => MessageType::MtTransactions,
            Self::HaveShortTxs(_) => MessageType::MtHaveShortTxs,
            Self::GetShortTxs(_) => MessageType::MtGetShortTxs,
            Self::Unknown { message_type, .. } => MessageType::Unknown(*message_type),
        }
    }

    /// Serializes this message's Protobuf payload (or raw bytes for `Hello` / `Unknown`).
    #[must_use]
    pub fn to_proto_bytes(&self) -> Bytes {
        match self {
            Self::Hello(raw) | Self::Unknown { payload: raw, .. } => Bytes::copy_from_slice(raw),
            Self::Manifests(m) => m.to_proto_bytes(),
            Self::Ping(m) => m.to_proto_bytes(),
            Self::Cluster(m) => m.to_proto_bytes(),
            Self::Endpoints(m) => m.to_proto_bytes(),
            Self::Transaction(m) => m.to_proto_bytes(),
            Self::GetLedger(m) => m.to_proto_bytes(),
            Self::LedgerData(m) => m.to_proto_bytes(),
            Self::ProposeSet(m) => m.to_proto_bytes(),
            Self::StatusChange(m) => m.to_proto_bytes(),
            Self::HaveTransactionSet(m) => m.to_proto_bytes(),
            Self::Validation(m) => m.to_proto_bytes(),
            Self::GetObjectByHash(m) => m.to_proto_bytes(),
            Self::Squelch(m) => m.to_proto_bytes(),
            Self::ValidatorListCollection(m) => m.to_proto_bytes(),
            Self::ProofPathRequest(m) => m.to_proto_bytes(),
            Self::ProofPathResponse(m) => m.to_proto_bytes(),
            Self::ReplayDeltaRequest(m) => m.to_proto_bytes(),
            Self::ReplayDeltaResponse(m) => m.to_proto_bytes(),
            Self::HaveTransactions(m) => m.to_proto_bytes(),
            Self::Transactions(m) => m.to_proto_bytes(),
            Self::HaveShortTxs(m) => m.to_proto_bytes(),
            Self::GetShortTxs(m) => m.to_proto_bytes(),
        }
    }

    /// Encodes this message as a 6-byte framed overlay packet into `dst`.
    pub fn encode_frame(&self, dst: &mut BytesMut) -> Result<(), OverlayError> {
        let payload = self.to_proto_bytes();
        encode_frame(self.message_type(), &payload, dst)
    }

    /// Decodes a [`PeerMessage`] from its wire [`MessageType`] and Protobuf payload.
    pub fn decode(message_type: MessageType, payload: &[u8]) -> Result<Self, OverlayError> {
        match message_type {
            MessageType::MtHello => Ok(Self::Hello(payload.to_vec())),
            MessageType::MtManifests => Ok(Self::Manifests(TMManifests::decode_proto(payload)?)),
            MessageType::MtPing => Ok(Self::Ping(TMPing::decode_proto(payload)?)),
            MessageType::MtCluster => Ok(Self::Cluster(TMCluster::decode_proto(payload)?)),
            MessageType::MtEndpoints => Ok(Self::Endpoints(TMEndpoints::decode_proto(payload)?)),
            MessageType::MtTransaction => {
                Ok(Self::Transaction(TMTransaction::decode_proto(payload)?))
            }
            MessageType::MtGetLedger => Ok(Self::GetLedger(TMGetLedger::decode_proto(payload)?)),
            MessageType::MtLedgerData => Ok(Self::LedgerData(TMLedgerData::decode_proto(payload)?)),
            MessageType::MtProposeLedger => {
                Ok(Self::ProposeSet(TMProposeSet::decode_proto(payload)?))
            }
            MessageType::MtStatusChange => {
                Ok(Self::StatusChange(TMStatusChange::decode_proto(payload)?))
            }
            MessageType::MtHaveSet => Ok(Self::HaveTransactionSet(
                TMHaveTransactionSet::decode_proto(payload)?,
            )),
            MessageType::MtValidation => Ok(Self::Validation(TMValidation::decode_proto(payload)?)),
            MessageType::MtGetObjects => Ok(Self::GetObjectByHash(
                TMGetObjectByHash::decode_proto(payload)?,
            )),
            MessageType::MtSquelch => Ok(Self::Squelch(TMSquelch::decode_proto(payload)?)),
            MessageType::MtValidatorListCollection => Ok(Self::ValidatorListCollection(
                TMValidatorListCollection::decode_proto(payload)?,
            )),
            MessageType::MtProofPathReq => Ok(Self::ProofPathRequest(
                TMProofPathRequest::decode_proto(payload)?,
            )),
            MessageType::MtProofPathResponse => Ok(Self::ProofPathResponse(
                TMProofPathResponse::decode_proto(payload)?,
            )),
            MessageType::MtReplayDeltaReq => Ok(Self::ReplayDeltaRequest(
                TMReplayDeltaRequest::decode_proto(payload)?,
            )),
            MessageType::MtReplayDeltaResponse => Ok(Self::ReplayDeltaResponse(
                TMReplayDeltaResponse::decode_proto(payload)?,
            )),
            MessageType::MtHaveTransactions => Ok(Self::HaveTransactions(
                TMHaveTransactions::decode_proto(payload)?,
            )),
            MessageType::MtTransactions => {
                Ok(Self::Transactions(TMTransactions::decode_proto(payload)?))
            }
            MessageType::MtHaveShortTxs => {
                Ok(Self::HaveShortTxs(TMHaveShortTxs::decode_proto(payload)?))
            }
            MessageType::MtGetShortTxs => {
                Ok(Self::GetShortTxs(TMGetShortTxs::decode_proto(payload)?))
            }
            MessageType::Unknown(code) => Ok(Self::Unknown {
                message_type: code,
                payload: payload.to_vec(),
            }),
        }
    }
}

#[cfg(test)]
mod repeated_cap_tests {
    use super::*;

    #[test]
    fn cluster_and_validator_list_collection_enforce_repeated_caps() {
        let mut w_nodes = ProtoWriter::new();
        for _ in 0..=MAX_PROTO_META_ITEMS {
            w_nodes.write_message(1, |sub| {
                sub.write_string(1, "n9Test");
                sub.write_varint_u32(2, 0);
            });
        }
        assert!(TMCluster::decode_proto(&w_nodes.into_bytes()).is_err());

        let mut w_sources = ProtoWriter::new();
        for _ in 0..=MAX_PROTO_META_ITEMS {
            w_sources.write_message(2, |sub| {
                sub.write_string(1, "src");
                sub.write_varint_u32(2, 1);
            });
        }
        assert!(TMCluster::decode_proto(&w_sources.into_bytes()).is_err());

        let mut w_blobs = ProtoWriter::new();
        w_blobs.write_varint_u32(1, 2);
        w_blobs.write_bytes(2, b"manifest");
        for _ in 0..=MAX_PROTO_META_ITEMS {
            w_blobs.write_message(3, |sub| {
                sub.write_bytes(1, b"blob");
                sub.write_bytes(2, b"sig");
            });
        }
        assert!(TMValidatorListCollection::decode_proto(&w_blobs.into_bytes()).is_err());
    }

    #[test]
    fn propose_set_suppression_id_normalizes_high_s_malleable_twin() {
        use xrpl_crypto::{ecdsa_canonicality, EcdsaCanonicality, Seed};

        const SECP256K1_N: [u8; 32] = [
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C,
            0xD0, 0x36, 0x41, 0x41,
        ];

        fn encode_der_int(val: &[u8; 32]) -> Vec<u8> {
            let trimmed = match val.iter().position(|&b| b != 0) {
                Some(idx) => &val[idx..],
                None => &[0u8][..],
            };
            let mut out = Vec::with_capacity(2 + 1 + trimmed.len());
            out.push(0x02);
            if (trimmed[0] & 0x80) != 0 {
                out.push((trimmed.len() + 1) as u8);
                out.push(0x00);
            } else {
                out.push(trimmed.len() as u8);
            }
            out.extend_from_slice(trimmed);
            out
        }

        let seed = Seed::from_passphrase("m2-suppression-twin");
        let (_, sk) = seed.derive_node_keypair(KeyType::Secp256k1).unwrap();
        let mut prop = TMProposeSet {
            propose_seq: 1,
            current_tx_hash: Hash256([0x11; 32]),
            node_pub_key: Vec::new(),
            close_time: 750_000_000,
            signature: Vec::new(),
            previous_ledger: Hash256([0x22; 32]),
            checked_signature: None,
            added_transactions: Vec::new(),
            removed_transactions: Vec::new(),
            hops: None,
            sig_preverified: false,
        };
        prop.sign(&sk, KeyType::Secp256k1).unwrap();
        assert_eq!(
            ecdsa_canonicality(&prop.signature),
            Some(EcdsaCanonicality::FullyCanonical)
        );

        // Parse r and s from low-S DER and construct high-S twin (s' = n - s).
        let sig = &prop.signature;
        let r_len = usize::from(sig[3]);
        let r_slice = &sig[4..4 + r_len];
        let s_offset = 4 + r_len;
        let s_len = usize::from(sig[s_offset + 1]);
        let s_slice = &sig[s_offset + 2..s_offset + 2 + s_len];

        let mut s_be = [0u8; 32];
        let s_trimmed = if s_slice.len() == 33 {
            &s_slice[1..]
        } else {
            s_slice
        };
        s_be[32 - s_trimmed.len()..].copy_from_slice(s_trimmed);

        let mut high_s = [0u8; 32];
        let mut borrow = 0u16;
        for i in (0..32).rev() {
            let lhs = u16::from(SECP256K1_N[i]);
            let rhs = u16::from(s_be[i]) + borrow;
            if lhs >= rhs {
                high_s[i] = (lhs - rhs) as u8;
                borrow = 0;
            } else {
                high_s[i] = (lhs + 256 - rhs) as u8;
                borrow = 1;
            }
        }
        assert_eq!(borrow, 0);

        let mut r_be = [0u8; 32];
        let r_trimmed = if r_slice.len() == 33 {
            &r_slice[1..]
        } else {
            r_slice
        };
        r_be[32 - r_trimmed.len()..].copy_from_slice(r_trimmed);

        let r_der = encode_der_int(&r_be);
        let s_der = encode_der_int(&high_s);
        let mut high_s_sig = Vec::with_capacity(2 + r_der.len() + s_der.len());
        high_s_sig.push(0x30);
        high_s_sig.push((r_der.len() + s_der.len()) as u8);
        high_s_sig.extend_from_slice(&r_der);
        high_s_sig.extend_from_slice(&s_der);

        assert_eq!(
            ecdsa_canonicality(&high_s_sig),
            Some(EcdsaCanonicality::Canonical)
        );
        let mut twin = prop.clone();
        twin.signature = high_s_sig;
        assert!(twin.verify_signature().unwrap());
        assert_ne!(twin.signature, prop.signature);
        assert_eq!(twin.suppression_id(), prop.suppression_id());
    }

    #[test]
    fn txrr2_short_tx_messages_roundtrip_and_reject_invalid_payloads() {
        // Roundtrip TMHaveShortTxs
        let have = TMHaveShortTxs {
            short_ids: vec![0, 1, 0x0123_4567_89ab_cdef, u64::MAX],
        };
        let have_bytes = have.to_proto_bytes();
        let decoded_have = TMHaveShortTxs::decode_proto(&have_bytes).unwrap();
        assert_eq!(decoded_have, have);

        let mut frame = BytesMut::new();
        PeerMessage::HaveShortTxs(have.clone())
            .encode_frame(&mut frame)
            .unwrap();
        let (mt, payload) = crate::framing::try_decode_frame(&mut frame)
            .unwrap()
            .unwrap();
        assert_eq!(mt, MessageType::MtHaveShortTxs);
        assert_eq!(
            PeerMessage::decode(mt, &payload).unwrap(),
            PeerMessage::HaveShortTxs(have)
        );

        // Roundtrip TMGetShortTxs
        let get = TMGetShortTxs {
            short_ids: vec![42, 0xdead_beef_cafe_babe],
        };
        let get_bytes = get.to_proto_bytes();
        let decoded_get = TMGetShortTxs::decode_proto(&get_bytes).unwrap();
        assert_eq!(decoded_get, get);

        // Reject len % 8 != 0
        let mut bad_len = ProtoWriter::new();
        bad_len.write_bytes(1, &[1, 2, 3, 4, 5, 6, 7]);
        let bad_bytes = bad_len.into_bytes();
        assert!(TMHaveShortTxs::decode_proto(&bad_bytes).is_err());
        assert!(TMGetShortTxs::decode_proto(&bad_bytes).is_err());

        // Reject oversized TMHaveShortTxs (> 512 IDs)
        let over_have = TMHaveShortTxs {
            short_ids: (0..=(MAX_HAVE_SHORT_TXS as u64)).collect(),
        };
        assert!(TMHaveShortTxs::decode_proto(&over_have.to_proto_bytes()).is_err());

        // Reject oversized TMGetShortTxs (> 256 IDs)
        let over_get = TMGetShortTxs {
            short_ids: (0..=(MAX_GET_SHORT_TXS as u64)).collect(),
        };
        assert!(TMGetShortTxs::decode_proto(&over_get.to_proto_bytes()).is_err());

        // Exact max limits succeed
        let max_have = TMHaveShortTxs {
            short_ids: (0..(MAX_HAVE_SHORT_TXS as u64)).collect(),
        };
        assert_eq!(
            TMHaveShortTxs::decode_proto(&max_have.to_proto_bytes()).unwrap(),
            max_have
        );
        let max_get = TMGetShortTxs {
            short_ids: (0..(MAX_GET_SHORT_TXS as u64)).collect(),
        };
        assert_eq!(
            TMGetShortTxs::decode_proto(&max_get.to_proto_bytes()).unwrap(),
            max_get
        );
    }

    #[test]
    fn tm_transaction_rejects_raw_transaction_exceeding_1mib() {
        let max = max_payload_len(MessageType::MtTransaction);
        let exact_tx = TMTransaction {
            raw_transaction: vec![0x42; max],
            status: TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        assert_eq!(
            TMTransaction::decode_proto(&exact_tx.to_proto_bytes())
                .unwrap()
                .raw_transaction
                .len(),
            max
        );

        let oversized_tx = TMTransaction {
            raw_transaction: vec![0x42; max + 1],
            status: TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        assert!(matches!(
            TMTransaction::decode_proto(&oversized_tx.to_proto_bytes()),
            Err(OverlayError::PayloadTooLarge { size, max: m }) if size == max + 1 && m == max
        ));

        let batch = TMTransactions {
            transactions: vec![oversized_tx],
        };
        assert!(matches!(
            TMTransactions::decode_proto(&batch.to_proto_bytes()),
            Err(OverlayError::PayloadTooLarge { size, max: m }) if size == max + 1 && m == max
        ));
    }

    #[test]
    fn from_shamap_nodes_near_8mib_cap_encodes_within_wire_limit() {
        let mut map = SHAMap::new(xrpl_shamap::SHAMapKind::State);
        for i in 0u32..2_050 {
            // Assign each leaf a unique 3-nibble prefix in bytes 0..2 so zero leaves
            // collide at depth 3 and the depth-3 traversal saturates the 8 MiB cap.
            let mut key = [0u8; 32];
            key[0] = ((i >> 4) & 0xFF) as u8;
            key[1] = ((i & 0x0F) << 4) as u8;
            map.insert(key, vec![(i & 0xFF) as u8; 4_160]).unwrap();
        }
        let root_hash = Hash256(map.root_hash());

        let reply = TMLedgerData::from_shamap_nodes(
            root_hash,
            90_000_000,
            TMLedgerInfoType::LiAsNode,
            &map,
            &[SHAMapNodeID::root()],
            3,
            false,
        )
        .expect("from_shamap_nodes should succeed")
        .with_request_cookie(Some(u32::MAX));

        let encoded_payload = reply.to_proto_bytes();
        assert!(
            encoded_payload.len() > 7 * 1024 * 1024,
            "expected reply to saturate near 8 MiB cap, got {} bytes ({} nodes)",
            encoded_payload.len(),
            reply.nodes.len()
        );
        assert!(
            encoded_payload.len() <= max_payload_len(MessageType::MtLedgerData),
            "encoded TMLedgerData payload {} exceeds 8 MiB wire cap",
            encoded_payload.len()
        );
        let mut frame = BytesMut::new();
        PeerMessage::LedgerData(reply)
            .encode_frame(&mut frame)
            .expect("from_shamap_nodes reply must always encode within MtLedgerData 8 MiB limit");
    }

    #[test]
    fn tm_transactions_zstd_roundtrip_and_rejects_corrupt_or_oversized() {
        let txs: Vec<TMTransaction> = (0..16u8)
            .map(|i| TMTransaction {
                raw_transaction: vec![0xAB; 240]
                    .into_iter()
                    .chain(std::iter::once(i))
                    .collect(),
                status: TransactionStatus::TsNew,
                receive_timestamp: Some(851_514_500 + u64::from(i)),
                deferred: Some(false),
            })
            .collect();
        let batch = TMTransactions {
            transactions: txs.clone(),
        };
        // Legacy default encode_proto stays uncompressed field-1 for backward compatibility.
        let legacy_encoded = batch.to_proto_bytes();
        assert!(legacy_encoded.len() > 3800);
        assert_eq!(
            TMTransactions::decode_proto(&legacy_encoded).unwrap(),
            batch
        );

        // Negotiated zstd frame uses field-2 and shrinks the 16-tx batch dramatically.
        let mut zstd_frame = BytesMut::new();
        batch.encode_frame_zstd(true, &mut zstd_frame).unwrap();
        let (mt, payload) = crate::framing::try_decode_frame(&mut zstd_frame)
            .unwrap()
            .unwrap();
        assert_eq!(mt, MessageType::MtTransactions);
        assert!(
            payload.len() < 1024,
            "expected zstd compression on 16-tx batch, got {} bytes",
            payload.len()
        );
        let decoded = TMTransactions::decode_proto(&payload).unwrap();
        assert_eq!(decoded, batch);

        // Duplicate field 2 must be rejected cleanly.
        let mut dup_writer = ProtoWriter::new();
        let tiny = zstd::bulk::compress(&[], 1).unwrap();
        dup_writer.write_bytes(2, &tiny);
        dup_writer.write_bytes(2, &tiny);
        assert!(TMTransactions::decode_proto(&dup_writer.into_bytes()).is_err());

        // Corrupt zstd bytes in field 2 must be rejected cleanly.
        let mut bad_writer = ProtoWriter::new();
        bad_writer.write_bytes(2, b"not-valid-zstd");
        assert!(TMTransactions::decode_proto(&bad_writer.into_bytes()).is_err());

        // Decompression bomb (> MAX_ZSTD_TX_BATCH_BYTES = 2 MiB) must be rejected cleanly.
        assert_eq!(MAX_ZSTD_TX_BATCH_BYTES, 2 * 1024 * 1024);
        let zeros = vec![0u8; MAX_ZSTD_TX_BATCH_BYTES + 4096];
        let bomb = zstd::bulk::compress(&zeros, 1).unwrap();
        let mut bomb_writer = ProtoWriter::new();
        bomb_writer.write_bytes(2, &bomb);
        assert!(TMTransactions::decode_proto(&bomb_writer.into_bytes()).is_err());

        // When txzstd=1 was not negotiated (`allow_zstd = false`), field 2 must be rejected,
        // while uncompressed field 1 still succeeds with 0 decompressed bytes.
        assert!(TMTransactions::decode_proto_with_options(&payload, false).is_err());
        let (uncompressed_decoded, uncompressed_zstd_bytes) =
            TMTransactions::decode_proto_with_options(&legacy_encoded, false).unwrap();
        assert_eq!(uncompressed_decoded, batch);
        assert_eq!(uncompressed_zstd_bytes, 0);

        // When allowed, decode_proto_with_options reports extra decompressed bytes
        // (`decompressed_len - compressed_len`).
        let (zstd_decoded, zstd_extra_bytes) =
            TMTransactions::decode_proto_with_options(&payload, true).unwrap();
        assert_eq!(zstd_decoded, batch);
        let compressed_len = zstd::bulk::compress(&legacy_encoded, 1).unwrap().len();
        assert_eq!(
            zstd_extra_bytes,
            legacy_encoded.len().saturating_sub(compressed_len)
        );

        // Mixed field-1 + field-2 frames (in either order) and unknown outer fields
        // alongside field 2 must be rejected so extra-byte charging cannot be bypassed.
        let compressed_inner = zstd::bulk::compress(&legacy_encoded, 1).unwrap();
        let mut mixed_1_then_2 = ProtoWriter::new();
        mixed_1_then_2.write_message(1, |sub| batch.transactions[0].encode_proto(sub));
        mixed_1_then_2.write_bytes(2, &compressed_inner);
        assert!(
            TMTransactions::decode_proto_with_options(&mixed_1_then_2.into_bytes(), true).is_err()
        );

        let mut mixed_2_then_1 = ProtoWriter::new();
        mixed_2_then_1.write_bytes(2, &compressed_inner);
        mixed_2_then_1.write_message(1, |sub| batch.transactions[0].encode_proto(sub));
        assert!(
            TMTransactions::decode_proto_with_options(&mixed_2_then_1.into_bytes(), true).is_err()
        );

        let mut unknown_then_2 = ProtoWriter::new();
        unknown_then_2.write_bytes(9, &vec![0xAA; 1024]);
        unknown_then_2.write_bytes(2, &compressed_inner);
        assert!(
            TMTransactions::decode_proto_with_options(&unknown_then_2.into_bytes(), true).is_err()
        );

        // Unknown inner fields inside zstd payload must be rejected cleanly (anti-CPU-amplification).
        let mut unknown_inner = ProtoWriter::new();
        unknown_inner.write_bytes(9, &vec![0x42; 1024]);
        let unknown_zstd = zstd::bulk::compress(&unknown_inner.into_bytes(), 1).unwrap();
        let mut unknown_writer = ProtoWriter::new();
        unknown_writer.write_bytes(2, &unknown_zstd);
        assert!(
            TMTransactions::decode_proto_with_options(&unknown_writer.into_bytes(), true).is_err()
        );

        let mut field2_then_unknown = ProtoWriter::new();
        field2_then_unknown.write_bytes(2, &compressed_inner);
        field2_then_unknown.write_bytes(9, &vec![0xAA; 1024]);
        assert!(
            TMTransactions::decode_proto_with_options(&field2_then_unknown.into_bytes(), true)
                .is_err()
        );

        // A zstd frame declaring a window > 2 MiB (window_log > 21, e.g. 27 = 128 MiB)
        // must be rejected before allocating a huge decompression window.
        let mut big_window_compressed = Vec::new();
        {
            use std::io::Write;
            let mut enc = zstd::stream::write::Encoder::new(&mut big_window_compressed, 1).unwrap();
            enc.window_log(27).unwrap();
            enc.write_all(&legacy_encoded).unwrap();
            enc.finish().unwrap();
        }
        let mut big_win_writer = ProtoWriter::new();
        big_win_writer.write_bytes(2, &big_window_compressed);
        let big_win_err =
            TMTransactions::decode_proto_with_options(&big_win_writer.into_bytes(), true)
                .unwrap_err();
        assert!(
            big_win_err
                .to_string()
                .contains("failed to decompress zstd"),
            "expected zstd window_log_max rejection, got: {big_win_err}"
        );
    }
}
