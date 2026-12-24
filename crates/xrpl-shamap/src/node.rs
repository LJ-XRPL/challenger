//! SHAMap node types, canonical hashing (`MLN\0`, `TXN\0`, `SND\0`, `MIN\0`, `INR\0`),
//! and wire/NodeStore serialization codecs.

use std::sync::{Arc, OnceLock};

use serde::{Deserialize, Serialize};
use xrpl_crypto::{sha512_half_prefixed, HashPrefix};

use crate::error::SHAMapError;
use crate::node_id::BRANCH_FACTOR;

/// Wire node type byte for `TransactionNoMeta` leaf (`TXN\0`).
pub const WIRE_TYPE_TRANSACTION: u8 = 0;

/// Wire node type byte for `AccountState` leaf (`MLN\0`).
pub const WIRE_TYPE_ACCOUNT_STATE: u8 = 1;

/// Wire node type byte for full 16-branch inner node (`MIN\0`, `>= 12` branches).
pub const WIRE_TYPE_INNER: u8 = 2;

/// Wire node type byte for compressed sparse inner node (`MIN\0`, `< 12` branches).
pub const WIRE_TYPE_COMPRESSED_INNER: u8 = 3;

/// Wire node type byte for `TransactionWithMeta` leaf (`SND\0`).
pub const WIRE_TYPE_TRANSACTION_WITH_META: u8 = 4;

/// Minimum branch count at which `rippled` switches from compressed (`3`) to full (`2`) wire inner encoding.
pub const FULL_INNER_WIRE_THRESHOLD: usize = 12;

/// `rippled`'s `kMinShaMapItemBytes` minimum payload size for strict wire/NodeStore leaf validation.
pub const MIN_WIRE_ITEM_BYTES: usize = 12;

/// Kind of data stored inside a [`crate::SHAMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SHAMapKind {
    /// Ledger account state tree (`tnACCOUNT_STATE`, prefix `MLN\0`).
    State,
    /// Transaction set without metadata (`tnTRANSACTION_NM`, prefix `TXN\0`).
    TransactionNoMeta,
    /// Closed-ledger transaction + metadata tree (`tnTRANSACTION_MD`, prefix `SND\0`).
    TransactionWithMeta,
}

impl SHAMapKind {
    /// Returns the [`SHAMapNodeType`] for leaf nodes in a map of this kind.
    #[must_use]
    pub const fn leaf_node_type(self) -> SHAMapNodeType {
        match self {
            Self::State => SHAMapNodeType::AccountState,
            Self::TransactionNoMeta => SHAMapNodeType::TransactionNm,
            Self::TransactionWithMeta => SHAMapNodeType::TransactionMd,
        }
    }

    /// Returns the trailing wire type byte (`0`, `1`, or `4`) for leaves of this kind.
    #[must_use]
    pub const fn leaf_wire_type(self) -> u8 {
        match self {
            Self::State => WIRE_TYPE_ACCOUNT_STATE,
            Self::TransactionNoMeta => WIRE_TYPE_TRANSACTION,
            Self::TransactionWithMeta => WIRE_TYPE_TRANSACTION_WITH_META,
        }
    }

    /// Returns the 4-byte [`HashPrefix`] for leaves of this kind.
    #[must_use]
    pub const fn leaf_hash_prefix(self) -> HashPrefix {
        match self {
            Self::State => HashPrefix::LeafNode,
            Self::TransactionNoMeta => HashPrefix::TransactionId,
            Self::TransactionWithMeta => HashPrefix::TxNode,
        }
    }
}

/// Discriminator matching `rippled::SHAMapNodeType`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SHAMapNodeType {
    /// 16-branch radix inner node (`MIN\0`).
    Inner = 1,
    /// Transaction without metadata leaf (`TXN\0`).
    TransactionNm = 2,
    /// Transaction with metadata leaf (`SND\0`).
    TransactionMd = 3,
    /// Account state leaf (`MLN\0`).
    AccountState = 4,
}

/// Computes the canonical 32-byte hash of a SHAMap leaf node.
///
/// - [`SHAMapKind::State`]: `[0u8; 32]` if `data.is_empty()`, otherwise `sha512_half(MLN\0 || data || key)`.
/// - [`SHAMapKind::TransactionNoMeta`]: `sha512_half(TXN\0 || data)` (key is not appended).
/// - [`SHAMapKind::TransactionWithMeta`]: `sha512_half(SND\0 || data || key)`.
#[must_use]
pub fn compute_leaf_hash(kind: SHAMapKind, key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    match kind {
        SHAMapKind::State => {
            if data.is_empty() {
                [0u8; 32]
            } else {
                sha512_half_prefixed(HashPrefix::LeafNode, &[data, key])
            }
        }
        SHAMapKind::TransactionNoMeta => sha512_half_prefixed(HashPrefix::TransactionId, &[data]),
        SHAMapKind::TransactionWithMeta => sha512_half_prefixed(HashPrefix::TxNode, &[data, key]),
    }
}

/// Computes the canonical `MIN\0` hash of a 16-branch SHAMap inner node (`516` bytes total).
///
/// Returns `[0u8; 32]` if all 16 child hashes are `[0u8; 32]`.
#[must_use]
pub fn compute_inner_hash(child_hashes: &[[u8; 32]; BRANCH_FACTOR]) -> [u8; 32] {
    if child_hashes.iter().all(|h| *h == [0u8; 32]) {
        return [0u8; 32];
    }
    sha512_half_prefixed(HashPrefix::InnerNode, &[child_hashes.as_flattened()])
}

/// Computes the secondary v2 `INR\0` inner-node hash (`INR\0 || u16_be_bitmask || non_empty_children`).
///
/// Returns `[0u8; 32]` if all 16 child hashes are `[0u8; 32]`.
/// Canonical XRPL ledger/state root hashing uses [`compute_inner_hash`] (`MIN\0`).
#[must_use]
pub fn compute_inner_hash_v2(child_hashes: &[[u8; 32]; BRANCH_FACTOR]) -> [u8; 32] {
    let mut mask: u16 = 0;
    let mut buf = [0u8; 2 + BRANCH_FACTOR * 32];
    let mut offset = 2usize;
    for (idx, h) in child_hashes.iter().enumerate() {
        if *h != [0u8; 32] {
            mask |= 1u16 << idx;
            buf[offset..offset + 32].copy_from_slice(h);
            offset += 32;
        }
    }
    if mask == 0 {
        return [0u8; 32];
    }
    buf[0..2].copy_from_slice(&mask.to_be_bytes());
    sha512_half_prefixed(HashPrefix::InnerNodeV2, &[&buf[..offset]])
}

/// Decoded representation of a wire-serialized or `NodeStore`-prefixed SHAMap node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedNode {
    /// Decoded v1 inner node (`MIN\0` / wire inner) with 16 child hashes (`[0; 32]` for empty
    /// branches) and computed v1 node hash.
    Inner {
        /// Child hashes for branches `0..16`.
        child_hashes: Box<[[u8; 32]; BRANCH_FACTOR]>,
        /// Computed v1 (`MIN\0`) node hash.
        hash: [u8; 32],
    },
    /// Decoded v2 inner node (`INR\0`) with 16 child hashes and computed v2 node hash.
    InnerV2 {
        /// Child hashes for branches `0..16`.
        child_hashes: Box<[[u8; 32]; BRANCH_FACTOR]>,
        /// Computed v2 (`INR\0`) node hash.
        hash: [u8; 32],
    },
    /// Decoded leaf node.
    Leaf {
        /// Leaf kind.
        kind: SHAMapKind,
        /// 32-byte lookup key.
        key: [u8; 32],
        /// Serialized item payload.
        data: Vec<u8>,
        /// Computed leaf hash.
        hash: [u8; 32],
    },
}

impl DecodedNode {
    /// Returns the 32-byte node hash.
    #[must_use]
    pub const fn hash(&self) -> [u8; 32] {
        match self {
            Self::Inner { hash, .. } | Self::InnerV2 { hash, .. } | Self::Leaf { hash, .. } => {
                *hash
            }
        }
    }

    /// Returns the [`SHAMapNodeType`] of this decoded node.
    #[must_use]
    pub const fn node_type(&self) -> SHAMapNodeType {
        match self {
            Self::Inner { .. } | Self::InnerV2 { .. } => SHAMapNodeType::Inner,
            Self::Leaf { kind, .. } => kind.leaf_node_type(),
        }
    }

    /// Parses a wire-serialized SHAMap node (`0..=4` trailing type byte).
    ///
    /// Rejects 0-byte leaf payloads and empty inner nodes while allowing synthetic
    /// short (`1..12` byte) payloads used in in-memory proofs. Use
    /// [`Self::from_wire_bytes_strict`] when enforcing `rippled`'s `kMinShaMapItemBytes = 12`.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, SHAMapError> {
        decode_wire_bytes(bytes, false)
    }

    /// Parses a wire-serialized SHAMap node enforcing `rippled`'s `kMinShaMapItemBytes = 12`
    /// and non-zero `AccountState` key invariants.
    pub fn from_wire_bytes_strict(bytes: &[u8]) -> Result<Self, SHAMapError> {
        decode_wire_bytes(bytes, true)
    }

    /// [`Self::from_wire_bytes`] for a buffer the caller gives up. A leaf keeps
    /// its payload in that buffer instead of copying it out.
    pub fn from_wire_vec(mut bytes: Vec<u8>) -> Result<Self, SHAMapError> {
        let kind = match bytes.last() {
            Some(&WIRE_TYPE_ACCOUNT_STATE) => SHAMapKind::State,
            Some(&WIRE_TYPE_TRANSACTION_WITH_META) => SHAMapKind::TransactionWithMeta,
            _ => return decode_wire_bytes(&bytes, false),
        };
        let Some(key) = wire_leaf_key(&bytes) else {
            return decode_wire_bytes(&bytes, false);
        };
        bytes.truncate(bytes.len() - 33);
        validate_leaf_payload(kind, &key, &bytes, false, SHAMapError::InvalidWireNode)?;
        bytes.shrink_to_fit();
        let hash = compute_leaf_hash(kind, &key, &bytes);
        Ok(Self::Leaf {
            kind,
            key,
            data: bytes,
            hash,
        })
    }

    /// Parses a `NodeStore`-prefixed SHAMap node (`MIN\0`, `INR\0`, `MLN\0`, `TXN\0`, or `SND\0`).
    ///
    /// Rejects 0-byte leaf payloads and empty inner nodes. Use
    /// [`Self::from_prefixed_bytes_strict`] when enforcing `kMinShaMapItemBytes = 12`.
    pub fn from_prefixed_bytes(bytes: &[u8]) -> Result<Self, SHAMapError> {
        decode_prefixed_bytes(bytes, false)
    }

    /// Parses a `NodeStore`-prefixed SHAMap node enforcing `rippled`'s `kMinShaMapItemBytes = 12`
    /// and non-zero `AccountState` key invariants.
    pub fn from_prefixed_bytes_strict(bytes: &[u8]) -> Result<Self, SHAMapError> {
        decode_prefixed_bytes(bytes, true)
    }
}

/// Key of a wire-serialized `AccountState` or `TransactionWithMeta` leaf, read
/// from the buffer without hashing it. `None` for an inner node, for a
/// `TransactionNoMeta` leaf (its key is its hash), and for a buffer too short
/// to hold a key.
#[must_use]
pub fn wire_leaf_key(bytes: &[u8]) -> Option<[u8; 32]> {
    let (&wire_type, body) = bytes.split_last()?;
    if wire_type != WIRE_TYPE_ACCOUNT_STATE && wire_type != WIRE_TYPE_TRANSACTION_WITH_META {
        return None;
    }
    let split = body.len().checked_sub(32)?;
    body[split..].try_into().ok()
}

fn validate_leaf_payload(
    kind: SHAMapKind,
    key: &[u8; 32],
    payload: &[u8],
    strict: bool,
    err_fn: fn(String) -> SHAMapError,
) -> Result<(), SHAMapError> {
    let min_len = if strict { MIN_WIRE_ITEM_BYTES } else { 1 };
    if payload.len() < min_len {
        return Err(err_fn(format!(
            "leaf payload too short: {} bytes (min {})",
            payload.len(),
            min_len
        )));
    }
    if strict && kind == SHAMapKind::State && *key == [0u8; 32] {
        return Err(err_fn("invalid AccountState node with zero key".to_owned()));
    }
    Ok(())
}

fn decode_tx_nm_leaf(
    body: &[u8],
    strict: bool,
    err_fn: fn(String) -> SHAMapError,
) -> Result<DecodedNode, SHAMapError> {
    let key = compute_leaf_hash(SHAMapKind::TransactionNoMeta, &[0u8; 32], body);
    validate_leaf_payload(SHAMapKind::TransactionNoMeta, &key, body, strict, err_fn)?;
    Ok(DecodedNode::Leaf {
        kind: SHAMapKind::TransactionNoMeta,
        key,
        data: body.to_vec(),
        hash: key,
    })
}

fn decode_keyed_leaf(
    kind: SHAMapKind,
    body: &[u8],
    strict: bool,
    label: &str,
    err_fn: fn(String) -> SHAMapError,
) -> Result<DecodedNode, SHAMapError> {
    let split = body
        .len()
        .checked_sub(32)
        .ok_or_else(|| err_fn(format!("{label} node shorter than 32-byte key")))?;
    let key: [u8; 32] = body[split..].try_into().expect("32-byte key");
    let data = &body[..split];
    validate_leaf_payload(kind, &key, data, strict, err_fn)?;
    let hash = compute_leaf_hash(kind, &key, data);
    Ok(DecodedNode::Leaf {
        kind,
        key,
        data: data.to_vec(),
        hash,
    })
}

fn decode_wire_bytes(bytes: &[u8], strict: bool) -> Result<DecodedNode, SHAMapError> {
    let (&wire_type, body) = bytes
        .split_last()
        .ok_or_else(|| SHAMapError::InvalidWireNode("empty wire buffer".to_owned()))?;

    match wire_type {
        WIRE_TYPE_TRANSACTION => decode_tx_nm_leaf(body, strict, SHAMapError::InvalidWireNode),
        WIRE_TYPE_ACCOUNT_STATE => decode_keyed_leaf(
            SHAMapKind::State,
            body,
            strict,
            "AccountState wire",
            SHAMapError::InvalidWireNode,
        ),
        WIRE_TYPE_TRANSACTION_WITH_META => decode_keyed_leaf(
            SHAMapKind::TransactionWithMeta,
            body,
            strict,
            "TransactionWithMeta wire",
            SHAMapError::InvalidWireNode,
        ),
        WIRE_TYPE_INNER => {
            if body.len() != BRANCH_FACTOR * 32 {
                return Err(SHAMapError::InvalidWireNode(format!(
                    "full inner wire node expected 512 bytes, got {}",
                    body.len()
                )));
            }
            let mut child_hashes = Box::new([[0u8; 32]; BRANCH_FACTOR]);
            for (idx, chunk) in body.as_chunks::<32>().0.iter().enumerate() {
                child_hashes[idx] = *chunk;
            }
            let hash = compute_inner_hash(&child_hashes);
            if hash == [0u8; 32] {
                return Err(SHAMapError::InvalidWireNode(
                    "empty full inner wire node".to_owned(),
                ));
            }
            Ok(DecodedNode::Inner { child_hashes, hash })
        }
        WIRE_TYPE_COMPRESSED_INNER => {
            if body.is_empty() || body.len() % 33 != 0 || body.len() > 33 * BRANCH_FACTOR {
                return Err(SHAMapError::InvalidWireNode(format!(
                    "invalid compressed inner wire node length: {}",
                    body.len()
                )));
            }
            let mut child_hashes = Box::new([[0u8; 32]; BRANCH_FACTOR]);
            let mut prev_branch: Option<usize> = None;
            for chunk in body.as_chunks::<33>().0 {
                let branch = chunk[32] as usize;
                if branch >= BRANCH_FACTOR {
                    return Err(SHAMapError::InvalidWireNode(format!(
                        "compressed inner branch index out of range: {branch}"
                    )));
                }
                if prev_branch.is_some_and(|p| branch <= p) {
                    return Err(SHAMapError::InvalidWireNode(format!(
                        "compressed inner branch index not strictly ascending: {branch}"
                    )));
                }
                if chunk[..32] == [0u8; 32] {
                    return Err(SHAMapError::InvalidWireNode(
                        "compressed inner chunk has zero hash".to_owned(),
                    ));
                }
                prev_branch = Some(branch);
                child_hashes[branch].copy_from_slice(&chunk[..32]);
            }
            let hash = compute_inner_hash(&child_hashes);
            if hash == [0u8; 32] {
                return Err(SHAMapError::InvalidWireNode(
                    "empty compressed inner wire node".to_owned(),
                ));
            }
            Ok(DecodedNode::Inner { child_hashes, hash })
        }
        other => Err(SHAMapError::InvalidWireNode(format!(
            "unknown wire node type: {other}"
        ))),
    }
}

fn decode_prefixed_bytes(bytes: &[u8], strict: bool) -> Result<DecodedNode, SHAMapError> {
    if bytes.len() < 4 {
        return Err(SHAMapError::InvalidPrefixedNode(
            "prefixed node shorter than 4-byte HashPrefix".to_owned(),
        ));
    }
    let prefix: [u8; 4] = bytes[..4].try_into().expect("4-byte prefix");
    let body = &bytes[4..];

    if prefix == HashPrefix::TransactionId.as_bytes() {
        decode_tx_nm_leaf(body, strict, SHAMapError::InvalidPrefixedNode)
    } else if prefix == HashPrefix::LeafNode.as_bytes() {
        decode_keyed_leaf(
            SHAMapKind::State,
            body,
            strict,
            "MLN\\0",
            SHAMapError::InvalidPrefixedNode,
        )
    } else if prefix == HashPrefix::TxNode.as_bytes() {
        decode_keyed_leaf(
            SHAMapKind::TransactionWithMeta,
            body,
            strict,
            "SND\\0",
            SHAMapError::InvalidPrefixedNode,
        )
    } else if prefix == HashPrefix::InnerNode.as_bytes() {
        if body.len() != BRANCH_FACTOR * 32 {
            return Err(SHAMapError::InvalidPrefixedNode(format!(
                "MIN\\0 node expected 512-byte body, got {}",
                body.len()
            )));
        }
        let mut child_hashes = Box::new([[0u8; 32]; BRANCH_FACTOR]);
        for (idx, chunk) in body.as_chunks::<32>().0.iter().enumerate() {
            child_hashes[idx] = *chunk;
        }
        let hash = compute_inner_hash(&child_hashes);
        if hash == [0u8; 32] {
            return Err(SHAMapError::InvalidPrefixedNode(
                "empty MIN\\0 inner node".to_owned(),
            ));
        }
        Ok(DecodedNode::Inner { child_hashes, hash })
    } else if prefix == HashPrefix::InnerNodeV2.as_bytes() {
        if body.len() < 2 {
            return Err(SHAMapError::InvalidPrefixedNode(
                "INR\\0 node shorter than 2-byte bitmask".to_owned(),
            ));
        }
        let mask = u16::from_be_bytes([body[0], body[1]]);
        let count = mask.count_ones() as usize;
        if count == 0 || body.len() != 2 + count * 32 {
            return Err(SHAMapError::InvalidPrefixedNode(format!(
                "INR\\0 node mask count ({count}) does not match body length ({})",
                body.len()
            )));
        }
        let mut child_hashes = Box::new([[0u8; 32]; BRANCH_FACTOR]);
        let mut offset = 2usize;
        for (idx, slot) in child_hashes.iter_mut().enumerate() {
            if (mask & (1u16 << idx)) != 0 {
                slot.copy_from_slice(&body[offset..offset + 32]);
                if *slot == [0u8; 32] {
                    return Err(SHAMapError::InvalidPrefixedNode(
                        "INR\\0 node contains zero child hash for set mask bit".to_owned(),
                    ));
                }
                offset += 32;
            }
        }
        let hash = compute_inner_hash_v2(&child_hashes);
        if hash == [0u8; 32] {
            return Err(SHAMapError::InvalidPrefixedNode(
                "empty INR\\0 inner node".to_owned(),
            ));
        }
        Ok(DecodedNode::InnerV2 { child_hashes, hash })
    } else {
        Err(SHAMapError::InvalidPrefixedNode(format!(
            "unknown HashPrefix: {}",
            hex::encode_upper(prefix)
        )))
    }
}

/// In-memory SHAMap leaf node.
#[derive(Debug, Clone)]
pub(crate) struct LeafNode {
    pub(crate) kind: SHAMapKind,
    pub(crate) key: [u8; 32],
    pub(crate) data: Vec<u8>,
    pub(crate) hash: [u8; 32],
}

impl LeafNode {
    pub(crate) fn new(kind: SHAMapKind, key: [u8; 32], data: Vec<u8>) -> Self {
        let hash = compute_leaf_hash(kind, &key, &data);
        Self {
            kind,
            key,
            data,
            hash,
        }
    }

    pub(crate) fn serialize_with_prefix(&self) -> Vec<u8> {
        let prefix = self.kind.leaf_hash_prefix().as_bytes();
        let mut out = Vec::with_capacity(4 + self.data.len() + 32);
        out.extend_from_slice(&prefix);
        out.extend_from_slice(&self.data);
        if self.kind != SHAMapKind::TransactionNoMeta {
            out.extend_from_slice(&self.key);
        }
        out
    }

    pub(crate) fn serialize_for_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.data.len() + 33);
        out.extend_from_slice(&self.data);
        if self.kind != SHAMapKind::TransactionNoMeta {
            out.extend_from_slice(&self.key);
        }
        out.push(self.kind.leaf_wire_type());
        out
    }
}

/// One of the 16 child slots inside an [`InnerNode`].
#[derive(Debug, Clone)]
pub(crate) enum BranchSlot {
    /// Absent child (`[0u8; 32]`).
    Empty,
    /// Known child hash that has not been fetched/loaded yet (partial sync).
    Unloaded(Box<[u8; 32]>),
    /// Loaded inner subtree.
    Inner(Arc<InnerNode>),
    /// Loaded leaf node.
    Leaf(Arc<LeafNode>),
}

impl BranchSlot {
    pub(crate) fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    pub(crate) fn hash(&self) -> [u8; 32] {
        match self {
            Self::Empty => [0u8; 32],
            Self::Unloaded(h) => **h,
            Self::Inner(inner) => inner.hash(),
            Self::Leaf(leaf) => leaf.hash,
        }
    }
}

/// In-memory 16-way SHAMap inner node with lock-free `OnceLock` cached hash.
#[derive(Debug)]
pub(crate) struct InnerNode {
    pub(crate) branches: [BranchSlot; BRANCH_FACTOR],
    pub(crate) cached_hash: OnceLock<[u8; 32]>,
    pub(crate) has_unloaded: bool,
}

impl Clone for InnerNode {
    fn clone(&self) -> Self {
        Self {
            branches: self.branches.clone(),
            // Reset cached hash whenever CoW clones this inner node for mutation.
            cached_hash: OnceLock::new(),
            has_unloaded: self.has_unloaded,
        }
    }
}

impl InnerNode {
    pub(crate) fn new() -> Self {
        Self {
            branches: std::array::from_fn(|_| BranchSlot::Empty),
            cached_hash: OnceLock::new(),
            has_unloaded: false,
        }
    }

    pub(crate) fn from_child_hashes(child_hashes: &[[u8; 32]; BRANCH_FACTOR]) -> Self {
        let mut has_unloaded = false;
        let branches = std::array::from_fn(|idx| {
            let h = child_hashes[idx];
            if h == [0u8; 32] {
                BranchSlot::Empty
            } else {
                has_unloaded = true;
                BranchSlot::Unloaded(Box::new(h))
            }
        });
        Self {
            branches,
            cached_hash: OnceLock::new(),
            has_unloaded,
        }
    }

    pub(crate) fn refresh_has_unloaded(&mut self) {
        self.has_unloaded = self.branches.iter().any(|slot| match slot {
            BranchSlot::Empty | BranchSlot::Leaf(_) => false,
            BranchSlot::Unloaded(_) => true,
            BranchSlot::Inner(child) => child.has_unloaded,
        });
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.branches.iter().all(BranchSlot::is_empty)
    }

    pub(crate) fn branch_count(&self) -> usize {
        self.branches.iter().filter(|b| !b.is_empty()).count()
    }

    pub(crate) fn child_hashes(&self) -> [[u8; 32]; BRANCH_FACTOR] {
        std::array::from_fn(|idx| self.branches[idx].hash())
    }

    pub(crate) fn hash(&self) -> [u8; 32] {
        *self.cached_hash.get_or_init(|| {
            let hashes = self.child_hashes();
            compute_inner_hash(&hashes)
        })
    }

    /// Computes the root hash in parallel across dirty 16-way child subtrees when at least
    /// 4 branches require hashing, falling back to [`Self::hash`] for small updates.
    pub(crate) fn hash_parallel(&self) -> [u8; 32] {
        *self.cached_hash.get_or_init(|| {
            let dirty_inners = self
                .branches
                .iter()
                .filter(|b| matches!(b, BranchSlot::Inner(n) if n.cached_hash.get().is_none()))
                .count();
            if dirty_inners < 4 {
                let hashes = self.child_hashes();
                return compute_inner_hash(&hashes);
            }
            use rayon::prelude::*;
            let mut hashes = [[0u8; 32]; BRANCH_FACTOR];
            hashes.par_iter_mut().enumerate().for_each(|(idx, slot)| {
                *slot = self.branches[idx].hash();
            });
            compute_inner_hash(&hashes)
        })
    }

    pub(crate) fn make_mut(arc: &mut Arc<Self>) -> &mut Self {
        let inner = Arc::make_mut(arc);
        let _ = inner.cached_hash.take();
        inner
    }

    /// Mutates `arc` (via CoW if shared) while preserving its `cached_hash`.
    ///
    /// Used when hydrating a hash-verified unloaded branch during sync: the subtree
    /// hash does not change, so ancestors must keep their cached hashes.
    pub(crate) fn make_mut_preserve_hash(arc: &mut Arc<Self>) -> &mut Self {
        let saved = arc.cached_hash.get().copied();
        let inner = Arc::make_mut(arc);
        if let Some(h) = saved {
            let _ = inner.cached_hash.set(h);
        }
        inner
    }

    pub(crate) fn serialize_with_prefix(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + BRANCH_FACTOR * 32);
        out.extend_from_slice(&HashPrefix::InnerNode.as_bytes());
        for slot in &self.branches {
            out.extend_from_slice(&slot.hash());
        }
        out
    }

    pub(crate) fn serialize_for_wire(&self) -> Vec<u8> {
        let count = self.branch_count();
        if count < FULL_INNER_WIRE_THRESHOLD {
            let mut out = Vec::with_capacity(count * 33 + 1);
            for (idx, slot) in self.branches.iter().enumerate() {
                let h = slot.hash();
                if h != [0u8; 32] {
                    out.extend_from_slice(&h);
                    out.push(idx as u8);
                }
            }
            out.push(WIRE_TYPE_COMPRESSED_INNER);
            out
        } else {
            let mut out = Vec::with_capacity(BRANCH_FACTOR * 32 + 1);
            for slot in &self.branches {
                out.extend_from_slice(&slot.hash());
            }
            out.push(WIRE_TYPE_INNER);
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_leaf_hash_vectors() {
        let key_vec =
            hex::decode("b92891fe4ef6cee585fdc6fda1e09eb4d386363158ec3321b8123e5a772c6ca8")
                .unwrap();
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_vec);
        let data = [0xAAu8; 16];

        assert_eq!(
            hex::encode_upper(compute_leaf_hash(SHAMapKind::State, &key, &data)),
            "ECCDCBDC28C29B7697FD6834880E6632096FD1A40137B83A2CF25D70CDB7C6BF"
        );
        assert_eq!(
            hex::encode_upper(compute_leaf_hash(
                SHAMapKind::TransactionWithMeta,
                &key,
                &data
            )),
            "5BFE6308482C779B81E4CBFB9114D75B651737D23958E06D3222E5620E2AB54F"
        );
        assert_eq!(
            hex::encode_upper(compute_leaf_hash(
                SHAMapKind::TransactionNoMeta,
                &key,
                &data
            )),
            "C63571763E57F6E3F7E8FE2025B4B5F1EA44594289E56049632B30D0AAEA19C6"
        );
        assert_eq!(compute_leaf_hash(SHAMapKind::State, &key, &[]), [0u8; 32]);
    }

    #[test]
    fn test_wire_and_prefix_roundtrip() {
        let key = [0x42u8; 32];
        let data = vec![0x11u8; 16];
        for kind in [
            SHAMapKind::State,
            SHAMapKind::TransactionWithMeta,
            SHAMapKind::TransactionNoMeta,
        ] {
            let leaf = LeafNode::new(kind, key, data.clone());
            let expected_key = if kind == SHAMapKind::TransactionNoMeta {
                leaf.hash
            } else {
                key
            };
            let leaf = LeafNode::new(kind, expected_key, data.clone());

            let wire = leaf.serialize_for_wire();
            let decoded_w = DecodedNode::from_wire_bytes_strict(&wire).unwrap();
            assert_eq!(
                decoded_w,
                DecodedNode::Leaf {
                    kind,
                    key: expected_key,
                    data: data.clone(),
                    hash: leaf.hash,
                }
            );

            let prefixed = leaf.serialize_with_prefix();
            let decoded_p = DecodedNode::from_prefixed_bytes_strict(&prefixed).unwrap();
            assert_eq!(decoded_p, decoded_w);
        }

        // Compressed (< 12) and full (>= 12) inner nodes
        let mut inner = InnerNode::new();
        for b in [0usize, 5, 15] {
            inner.branches[b] = BranchSlot::Unloaded(Box::new([b as u8 + 1; 32]));
        }
        let wire_c = inner.serialize_for_wire();
        assert_eq!(*wire_c.last().unwrap(), WIRE_TYPE_COMPRESSED_INNER);
        assert_eq!(wire_c.len(), 3 * 33 + 1);
        let dec_c = DecodedNode::from_wire_bytes(&wire_c).unwrap();
        assert_eq!(dec_c.hash(), inner.hash());

        let pref = inner.serialize_with_prefix();
        assert_eq!(pref.len(), 516);
        let dec_p = DecodedNode::from_prefixed_bytes(&pref).unwrap();
        assert_eq!(dec_p, dec_c);

        // INR\0 secondary helper roundtrip
        let mut inr = Vec::new();
        inr.extend_from_slice(&HashPrefix::InnerNodeV2.as_bytes());
        let mask: u16 = (1 << 0) | (1 << 5) | (1 << 15);
        inr.extend_from_slice(&mask.to_be_bytes());
        inr.extend_from_slice(&[1u8; 32]);
        inr.extend_from_slice(&[6u8; 32]);
        inr.extend_from_slice(&[16u8; 32]);
        let dec_v2 = DecodedNode::from_prefixed_bytes(&inr).unwrap();
        assert_eq!(dec_v2.hash(), compute_inner_hash_v2(&inner.child_hashes()));

        let mut full_inner = InnerNode::new();
        for (b, slot) in full_inner.branches.iter_mut().enumerate().take(12) {
            *slot = BranchSlot::Unloaded(Box::new([b as u8 + 1; 32]));
        }
        let wire_f = full_inner.serialize_for_wire();
        assert_eq!(*wire_f.last().unwrap(), WIRE_TYPE_INNER);
        assert_eq!(wire_f.len(), 513);
        let dec_f = DecodedNode::from_wire_bytes(&wire_f).unwrap();
        assert_eq!(dec_f.hash(), full_inner.hash());
    }
}
