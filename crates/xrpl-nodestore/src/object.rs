//! `NodeObjectType` (`0..=4`), `NodeObject`, and the canonical 9-byte prefix codec.

use core::fmt;

use serde::{Deserialize, Serialize};
use xrpl_shamap::{compute_ledger_header_hash, LedgerHeader, SHAMapKind, SHAMapNodeInfo};

use crate::error::NodeStoreError;

/// Length in bytes of the canonical `NodeStore` object prefix (`[0u8; 8] || [type_u8]`).
pub const NODE_OBJECT_PREFIX_LEN: usize = 9;

/// Discriminant identifying the kind of payload held in a [`NodeObject`].
///
/// Matches `specs/04-nodestore.md` (`0..=4`).
///
/// # Compatibility Note
/// Modern `rippled` (`DecodedBlob.cpp`) only accepts `0`, `1`, `3`, and `4`,
/// rejecting `2` (`HotTransaction`) as corrupt. `xrpl-nodestore` supports
/// encoding/decoding `HotTransaction = 2` per `specs/04-nodestore.md`, while
/// ledger and `SHAMap` persistence never emit `2`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeObjectType {
    /// Unspecified or NuDB-decompressed v1 inner node (`0`).
    HotUnknown = 0,
    /// Closed-ledger master header (`1`, `hotLEDGER`, 122-byte `LWR\0 || 118B`).
    HotLedger = 1,
    /// Legacy transaction node (`2`, `hotTRANSACTION`; deprecated in modern `rippled`).
    HotTransaction = 2,
    /// Account-state `SHAMap` node (`3`, `hotACCOUNT_NODE`, `MLN\0` / `MIN\0`).
    HotAccountNode = 3,
    /// Transaction-with-metadata `SHAMap` node (`4`, `hotTRANSACTION_NODE`, `SND\0` / `MIN\0`).
    HotTransactionNode = 4,
}

impl NodeObjectType {
    /// Parses a `u8` discriminant (`0..=4`) into a [`NodeObjectType`].
    pub const fn from_u8(value: u8) -> Result<Self, NodeStoreError> {
        match value {
            0 => Ok(Self::HotUnknown),
            1 => Ok(Self::HotLedger),
            2 => Ok(Self::HotTransaction),
            3 => Ok(Self::HotAccountNode),
            4 => Ok(Self::HotTransactionNode),
            other => Err(NodeStoreError::InvalidObjectType(other)),
        }
    }

    /// Returns the `u8` discriminant of this [`NodeObjectType`].
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for NodeObjectType {
    type Error = NodeStoreError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::from_u8(value)
    }
}

impl From<NodeObjectType> for u8 {
    fn from(value: NodeObjectType) -> Self {
        value.as_u8()
    }
}

impl fmt::Display for NodeObjectType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HotUnknown => f.write_str("HotUnknown"),
            Self::HotLedger => f.write_str("HotLedger"),
            Self::HotTransaction => f.write_str("HotTransaction"),
            Self::HotAccountNode => f.write_str("HotAccountNode"),
            Self::HotTransactionNode => f.write_str("HotTransactionNode"),
        }
    }
}

/// Content-addressable `NodeStore` blob keyed by a 32-byte digest.
///
/// Consistent with `rippled::NodeObject`, `NodeObject` does not enforce
/// `hash == sha512_half(data)` internally so synthetic/test keys remain valid;
/// cryptographic hash verification happens at the ledger/`SHAMap` layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeObject {
    /// Kind of object stored in `data`.
    pub object_type: NodeObjectType,
    /// 32-byte lookup key (typically `sha512_half` of the prefixed payload).
    pub hash: [u8; 32],
    /// Raw prefixed node payload (without the 9-byte `NodeStore` header).
    pub data: Vec<u8>,
}

impl NodeObject {
    /// Constructs a new [`NodeObject`].
    #[must_use]
    pub fn new(object_type: NodeObjectType, hash: [u8; 32], data: Vec<u8>) -> Self {
        Self {
            object_type,
            hash,
            data,
        }
    }

    /// Constructs a [`NodeObjectType::HotLedger`] object from a [`LedgerHeader`].
    ///
    /// Encodes the canonical 122-byte `LWR\0 || 118B` payload and keys it by
    /// `compute_ledger_header_hash(header)`.
    #[must_use]
    pub fn from_ledger_header(header: &LedgerHeader) -> Self {
        let hash = compute_ledger_header_hash(header);
        Self {
            object_type: NodeObjectType::HotLedger,
            hash,
            data: header.encode_prefixed().to_vec(),
        }
    }

    /// Constructs a [`NodeObject`] (`HotAccountNode` or `HotTransactionNode`)
    /// from a visited [`SHAMapNodeInfo`].
    #[must_use]
    pub fn from_shamap_node(kind: SHAMapKind, info: SHAMapNodeInfo) -> Self {
        let object_type = match kind {
            SHAMapKind::State => NodeObjectType::HotAccountNode,
            SHAMapKind::TransactionNoMeta | SHAMapKind::TransactionWithMeta => {
                NodeObjectType::HotTransactionNode
            }
        };
        Self {
            object_type,
            hash: info.hash,
            data: info.prefixed_bytes,
        }
    }

    /// Encodes this [`NodeObject`] with the canonical 9-byte `rippled` header:
    /// `[0u8; 8] || [object_type as u8] || data`.
    #[must_use]
    pub fn encode_blob(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(NODE_OBJECT_PREFIX_LEN + self.data.len());
        self.encode_blob_into(&mut out);
        out
    }

    /// Appends the canonical 9-byte prefixed encoding of this object into `out`.
    pub fn encode_blob_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[0u8; 8]);
        out.push(self.object_type.as_u8());
        out.extend_from_slice(&self.data);
    }

    /// Validates a 9-byte prefixed blob and returns `(object_type, payload)` without copying.
    pub(crate) fn parse_blob_ref(bytes: &[u8]) -> Result<(NodeObjectType, &[u8]), NodeStoreError> {
        if bytes.len() < NODE_OBJECT_PREFIX_LEN {
            return Err(NodeStoreError::InvalidBlob(format!(
                "blob shorter than 9-byte NodeObject header: {} bytes",
                bytes.len()
            )));
        }
        if bytes.len() == NODE_OBJECT_PREFIX_LEN {
            return Err(NodeStoreError::InvalidBlob(
                "NodeObject blob has empty payload (length 9)".to_owned(),
            ));
        }
        let object_type = NodeObjectType::from_u8(bytes[8])?;
        Ok((object_type, &bytes[NODE_OBJECT_PREFIX_LEN..]))
    }

    /// Decodes a 9-byte prefixed blob into a [`NodeObject`] keyed by `hash`.
    ///
    /// Matches `rippled::NodeStore::DecodedBlob`:
    /// - Bytes `0..8` are ignored (legacy unused ledger sequence slot).
    /// - Byte `8` must be a valid [`NodeObjectType`] (`0..=4`).
    /// - Payload `bytes[9..]` must be non-empty (`bytes.len() > 9`).
    pub fn decode_blob(hash: [u8; 32], bytes: &[u8]) -> Result<Self, NodeStoreError> {
        let (object_type, payload) = Self::parse_blob_ref(bytes)?;
        Ok(Self {
            object_type,
            hash,
            data: payload.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_node_object_type_discriminants() {
        for raw in 0..=4u8 {
            let ty = NodeObjectType::from_u8(raw).unwrap();
            assert_eq!(ty.as_u8(), raw);
            assert_eq!(NodeObjectType::try_from(raw).unwrap(), ty);
        }
        for bad in [5u8, 6, 128, 255] {
            assert!(matches!(
                NodeObjectType::from_u8(bad),
                Err(NodeStoreError::InvalidObjectType(v)) if v == bad
            ));
        }
    }

    #[test]
    fn test_encode_decode_blob_roundtrip_and_legacy_prefix() {
        for ty in [
            NodeObjectType::HotUnknown,
            NodeObjectType::HotLedger,
            NodeObjectType::HotTransaction,
            NodeObjectType::HotAccountNode,
            NodeObjectType::HotTransactionNode,
        ] {
            let obj = NodeObject::new(ty, [0x42; 32], vec![0xDE, 0xAD, 0xBE, 0xEF]);
            let encoded = obj.encode_blob();
            assert_eq!(encoded.len(), 9 + 4);
            assert_eq!(&encoded[..8], &[0u8; 8]);
            assert_eq!(encoded[8], ty.as_u8());
            assert_eq!(&encoded[9..], &[0xDE, 0xAD, 0xBE, 0xEF]);

            let decoded = NodeObject::decode_blob([0x42; 32], &encoded).unwrap();
            assert_eq!(decoded, obj);
        }

        // Legacy rippled blobs could carry non-zero bytes in 0..8.
        let legacy = [0, 0, 0, 0, 0, 0, 0x7F, 0x3A, 1, 0xAA];
        let decoded = NodeObject::decode_blob([0x11; 32], &legacy).unwrap();
        assert_eq!(decoded.object_type, NodeObjectType::HotLedger);
        assert_eq!(decoded.data, vec![0xAA]);
    }

    #[test]
    fn test_decode_blob_rejects_short_empty_and_invalid_type() {
        assert!(matches!(
            NodeObject::decode_blob([0; 32], &[]),
            Err(NodeStoreError::InvalidBlob(_))
        ));
        assert!(matches!(
            NodeObject::decode_blob([0; 32], &[0u8; 8]),
            Err(NodeStoreError::InvalidBlob(_))
        ));
        assert!(matches!(
            NodeObject::decode_blob([0; 32], &[0, 0, 0, 0, 0, 0, 0, 0, 1]),
            Err(NodeStoreError::InvalidBlob(_))
        ));
        assert!(matches!(
            NodeObject::decode_blob([0; 32], &[0, 0, 0, 0, 0, 0, 0, 0, 5, 0xAA]),
            Err(NodeStoreError::InvalidObjectType(5))
        ));
        assert!(matches!(
            NodeObject::decode_blob([0; 32], &[0, 0, 0, 0, 0, 0, 0, 0, 255, 0xAA]),
            Err(NodeStoreError::InvalidObjectType(255))
        ));
    }

    #[test]
    fn test_genesis_ledger_header_object_vector() {
        let mut header = LedgerHeader {
            ledger_seq: 1,
            drops: 100_000_000_000_000_000,
            parent_hash: [0u8; 32],
            tx_hash: [0u8; 32],
            account_hash: [0u8; 32],
            parent_close_time: 0,
            close_time: 0,
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            validated: false,
            accepted: false,
        };
        header.update_hash();
        let obj = NodeObject::from_ledger_header(&header);
        assert_eq!(obj.object_type, NodeObjectType::HotLedger);
        assert_eq!(
            hex::encode_upper(obj.hash),
            "A6E882A1DCE662A38B1CC195D28B23B5BE3838C14E4EC1A8A05260FFFCFB911E"
        );
        assert_eq!(obj.data.len(), 122);
        assert_eq!(&obj.data[..4], b"LWR\0");

        let blob = obj.encode_blob();
        assert_eq!(blob.len(), 131);
        assert_eq!(&blob[..9], &[0, 0, 0, 0, 0, 0, 0, 0, 1]);
    }
}
