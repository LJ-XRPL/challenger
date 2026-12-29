//! Stateless sparse 16-way XRPL SHAMap (`SparseSHAMap`) backed by verified Merkle witnesses.
//!
//! A `SparseSHAMap` starts from a trusted 32-byte `account_hash` (or `tx_hash`) root without
//! holding the full ledger state tree. As verified 16-way SHAMap Merkle proof paths (from
//! `TMGetLedger(LiAsNode)` or `TMProofPathResponse`) are ingested, unvisited subtrees remain
//! compact 32-byte `Stub` hashes while visited paths expand into full `Inner` and `Leaf` nodes.
//!
//! Once all keys touched by a transaction set have been ingested, calling [`SparseSHAMap::upsert`]
//! and [`SparseSHAMap::remove`] produces the **exact bit-for-bit post-state root hash** of a
//! full `SHAMap` — enabling zero-disk, zero-third-party-hub stateless execution and validation.

use crate::error::SHAMapError;
use crate::node::{compute_inner_hash, compute_leaf_hash, DecodedNode, SHAMapKind};
use crate::node_id::{select_branch, SHAMapNodeID, BRANCH_FACTOR, MAX_DEPTH};
use crate::proof::verify_and_decode_proof_path;

#[derive(Debug, Clone)]
enum SparseNode {
    /// Empty branch (`[0u8; 32]`).
    Empty,
    /// Unexpanded subtree represented solely by its verified 32-byte SHAMap hash.
    Stub([u8; 32]),
    /// Expanded leaf node.
    Leaf { key: [u8; 32], data: Vec<u8> },
    /// Expanded 16-way inner node.
    Inner(Box<[SparseNode; BRANCH_FACTOR]>),
}

impl SparseNode {
    fn empty_inner() -> Self {
        Self::Inner(Box::new(std::array::from_fn(|_| Self::Empty)))
    }

    fn hash(&self, kind: SHAMapKind) -> [u8; 32] {
        match self {
            Self::Empty => [0u8; 32],
            Self::Stub(h) => *h,
            Self::Leaf { key, data } => compute_leaf_hash(kind, key, data),
            Self::Inner(children) => {
                let mut hashes = [[0u8; 32]; BRANCH_FACTOR];
                for (i, child) in children.iter().enumerate() {
                    hashes[i] = child.hash(kind);
                }
                compute_inner_hash(&hashes)
            }
        }
    }
}

/// Witness-backed sparse 16-way SHAMap capable of exact root-hash recomputation after mutations.
#[derive(Debug, Clone)]
pub struct SparseSHAMap {
    kind: SHAMapKind,
    root: SparseNode,
    ingested_leaves: usize,
}

impl SparseSHAMap {
    /// Creates a new [`SparseSHAMap`] anchored to a verified 32-byte `root_hash`.
    #[must_use]
    pub fn new(kind: SHAMapKind, root_hash: [u8; 32]) -> Self {
        let root = if root_hash == [0u8; 32] {
            SparseNode::Empty
        } else {
            SparseNode::Stub(root_hash)
        };
        Self {
            kind,
            root,
            ingested_leaves: 0,
        }
    }

    /// Returns the tree kind (`State`, `TransactionNoMeta`, or `TransactionWithMeta`).
    #[must_use]
    pub const fn kind(&self) -> SHAMapKind {
        self.kind
    }

    /// Returns the number of leaf entries currently expanded in memory.
    #[must_use]
    pub const fn ingested_leaves(&self) -> usize {
        self.ingested_leaves
    }

    /// Computes the exact canonical 32-byte SHAMap root hash (`MIN\0` / `MLN\0`).
    #[must_use]
    pub fn root_hash(&self) -> [u8; 32] {
        self.root.hash(self.kind)
    }

    /// Looks up an expanded leaf by `key`.
    ///
    /// Returns `Ok(Some(bytes))` if present, `Ok(None)` if proven absent, or
    /// `Err(SHAMapError::InvalidProof)` if `key` falls inside an unexpanded `Stub` subtree.
    pub fn get(&self, key: &[u8; 32]) -> Result<Option<&[u8]>, SHAMapError> {
        let mut cur = &self.root;
        let mut depth: u8 = 0;
        loop {
            match cur {
                SparseNode::Empty => return Ok(None),
                SparseNode::Stub(_) => {
                    return Err(SHAMapError::InvalidProof(
                        "key falls inside unexpanded sparse subtree (witness required)".to_owned(),
                    ));
                }
                SparseNode::Leaf { key: k, data } => {
                    return Ok((k == key).then_some(data.as_slice()));
                }
                SparseNode::Inner(children) => {
                    if depth >= MAX_DEPTH {
                        return Ok(None);
                    }
                    cur = &children[usize::from(select_branch(depth, key))];
                    depth += 1;
                }
            }
        }
    }

    /// Cryptographically verifies a leaf-to-root wire proof path for `key` against the current
    /// `root_hash()` and expands every inner node and leaf along the path into this sparse map.
    ///
    /// Returns `Ok(Some(leaf_data))` if `key` is included, or `Ok(None)` if proven excluded.
    pub fn ingest_verified_proof(
        &mut self,
        key: &[u8; 32],
        path: &[Vec<u8>],
    ) -> Result<Option<Vec<u8>>, SHAMapError> {
        let expected_root = self.root_hash();
        let (leaf_data, decoded_root_to_leaf) =
            verify_and_decode_proof_path(&expected_root, key, path, Some(self.kind), None)?;

        let mut cur = &mut self.root;
        for (depth, node) in decoded_root_to_leaf.into_iter().enumerate() {
            match node {
                DecodedNode::Inner {
                    child_hashes: children,
                    ..
                } => {
                    if matches!(cur, SparseNode::Empty | SparseNode::Stub(_)) {
                        let arr = Box::new(std::array::from_fn(|i| {
                            if children[i] == [0u8; 32] {
                                SparseNode::Empty
                            } else {
                                SparseNode::Stub(children[i])
                            }
                        }));
                        *cur = SparseNode::Inner(arr);
                    }
                    let SparseNode::Inner(existing) = cur else {
                        return Err(SHAMapError::InvalidProof(
                            "sparse merge encountered leaf where inner node expected".to_owned(),
                        ));
                    };
                    // Fill any empty slots from verified sibling hashes if needed.
                    for (i, &h) in children.iter().enumerate() {
                        if matches!(existing[i], SparseNode::Empty) && h != [0u8; 32] {
                            existing[i] = SparseNode::Stub(h);
                        }
                    }
                    let branch = usize::from(select_branch(depth as u8, key));
                    cur = &mut existing[branch];
                }
                DecodedNode::InnerV2 { .. } => {
                    return Err(SHAMapError::InvalidProof(
                        "v2 INR\\0 inner node not supported in v1 SparseSHAMap".to_owned(),
                    ));
                }
                DecodedNode::Leaf {
                    key: found_key,
                    data,
                    ..
                } => {
                    if !matches!(cur, SparseNode::Leaf { .. }) {
                        self.ingested_leaves += 1;
                    }
                    *cur = SparseNode::Leaf {
                        key: found_key,
                        data,
                    };
                    break;
                }
            }
        }

        Ok(leaf_data)
    }

    /// Inserts or replaces a leaf at `key`. All ancestor inner nodes along `key`'s path must
    /// already be expanded (via [`Self::ingest_verified_proof`]).
    pub fn upsert(&mut self, key: [u8; 32], data: Vec<u8>) -> Result<(), SHAMapError> {
        if data.is_empty() {
            return Err(SHAMapError::InvalidState(
                "SHAMap leaf payload cannot be empty",
            ));
        }
        let added = upsert_rec(&mut self.root, key, data, 0)?;
        if added {
            self.ingested_leaves += 1;
        }
        Ok(())
    }

    /// Removes the leaf at `key`, collapsing single-leaf inner nodes to match canonical SHAMap
    /// structure. Returns `Ok(true)` if the leaf existed and was removed.
    pub fn remove(&mut self, key: &[u8; 32]) -> Result<bool, SHAMapError> {
        let mut candidate = self.root.clone();
        let removed =
            remove_rec(&mut candidate, key, 0, SHAMapNodeID::root()).map_err(|e| match e {
                RemoveErr::SHAMap(err) => err,
                RemoveErr::MissingSibling(_) => SHAMapError::InvalidProof(
                    "sibling witness required to determine inner-node collapse on delete"
                        .to_owned(),
                ),
            })?;
        self.root = candidate;
        if removed {
            self.ingested_leaves = self.ingested_leaves.saturating_sub(1);
        }
        Ok(removed)
    }

    /// Like [`Self::remove`], but if collapsing an inner node requires expanding a sibling
    /// `Stub`, returns `Ok(Err(sibling_node_id))` so the caller can fetch that exact node
    /// via `TMGetLedger(LiAsNode)` and retry.
    pub fn remove_or_need_sibling(
        &mut self,
        key: &[u8; 32],
    ) -> Result<Result<bool, SHAMapNodeID>, SHAMapError> {
        let mut candidate = self.root.clone();
        match remove_rec(&mut candidate, key, 0, SHAMapNodeID::root()) {
            Ok(removed) => {
                self.root = candidate;
                if removed {
                    self.ingested_leaves = self.ingested_leaves.saturating_sub(1);
                }
                Ok(Ok(removed))
            }
            Err(RemoveErr::MissingSibling(nid)) => Ok(Err(nid)),
            Err(RemoveErr::SHAMap(err)) => Err(err),
        }
    }

    /// Expands a single `Stub` node at `node_id` using raw `XRPL/2.3` wire bytes, verifying
    /// that the decoded node's canonical hash matches the `Stub`'s expected 32-byte hash.
    pub fn ingest_node_at(
        &mut self,
        node_id: SHAMapNodeID,
        wire_bytes: &[u8],
    ) -> Result<(), SHAMapError> {
        let decoded = DecodedNode::from_wire_bytes(wire_bytes)?;
        self.ingest_decoded_node_at(node_id, decoded)
    }

    /// Expands a single `Stub` node at `node_id` from an already-decoded [`DecodedNode`],
    /// verifying that its canonical hash matches the `Stub`'s expected 32-byte hash.
    pub fn ingest_decoded_node_at(
        &mut self,
        node_id: SHAMapNodeID,
        decoded: DecodedNode,
    ) -> Result<(), SHAMapError> {
        let node_hash = match &decoded {
            DecodedNode::Inner { child_hashes, .. } => {
                if node_id.depth() >= MAX_DEPTH {
                    return Err(SHAMapError::DepthExceeded);
                }
                compute_inner_hash(child_hashes)
            }
            DecodedNode::InnerV2 { .. } => {
                return Err(SHAMapError::InvalidPrefixedNode(
                    "v2 INR\\0 inner nodes are not supported in v1 SparseSHAMap".to_owned(),
                ));
            }
            DecodedNode::Leaf {
                kind: leaf_kind,
                key,
                data,
                ..
            } => {
                if node_id.is_root() || *leaf_kind != self.kind || !node_id.is_prefix_of(key) {
                    return Err(SHAMapError::InvalidProof(
                        "decoded leaf invalid for target node_id or map kind".to_owned(),
                    ));
                }
                compute_leaf_hash(self.kind, key, data)
            }
        };
        let target = navigate_mut(&mut self.root, node_id)?;
        match target {
            SparseNode::Stub(expected) => {
                if *expected != node_hash {
                    return Err(SHAMapError::HashMismatch {
                        expected: *expected,
                        actual: node_hash,
                    });
                }
                match decoded {
                    DecodedNode::Inner { child_hashes, .. } => {
                        let mut children = Box::new(std::array::from_fn(|_| SparseNode::Empty));
                        for (i, h) in child_hashes.iter().enumerate() {
                            if *h != [0u8; 32] {
                                children[i] = SparseNode::Stub(*h);
                            }
                        }
                        *target = SparseNode::Inner(children);
                    }
                    DecodedNode::InnerV2 { .. } => unreachable!("rejected above"),
                    DecodedNode::Leaf { key, data, .. } => {
                        *target = SparseNode::Leaf { key, data };
                        self.ingested_leaves = self.ingested_leaves.saturating_add(1);
                    }
                }
                Ok(())
            }
            SparseNode::Inner(_) | SparseNode::Leaf { .. } => {
                // Already expanded; verify hash matches.
                let actual = target.hash(self.kind);
                if actual != node_hash {
                    return Err(SHAMapError::HashMismatch {
                        expected: actual,
                        actual: node_hash,
                    });
                }
                Ok(())
            }
            SparseNode::Empty => Err(SHAMapError::InvalidProof(
                "cannot ingest node into empty branch".to_owned(),
            )),
        }
    }

    /// Finds the smallest leaf key strictly greater than `key` (and strictly less than `limit`
    /// if `Some`).
    ///
    /// If traversal encounters an unexpanded `Stub` subtree that may contain the successor,
    /// returns `Err(stub_node_id)` so the caller can fetch and ingest it via
    /// [`Self::ingest_node_at`] and retry.
    pub fn succ(
        &self,
        key: &[u8; 32],
        limit: Option<&[u8; 32]>,
    ) -> Result<Option<[u8; 32]>, SHAMapNodeID> {
        if let Some(lim) = limit {
            if lim <= key {
                return Ok(None);
            }
        }
        let candidate = succ_rec(&self.root, 0, SHAMapNodeID::root(), key)?;
        if let (Some(cand), Some(lim)) = (candidate, limit) {
            if cand >= *lim {
                return Ok(None);
            }
        }
        Ok(candidate)
    }
}

enum RemoveErr {
    SHAMap(SHAMapError),
    MissingSibling(SHAMapNodeID),
}

fn navigate_mut(
    root: &mut SparseNode,
    node_id: SHAMapNodeID,
) -> Result<&mut SparseNode, SHAMapError> {
    let mut cur = root;
    let raw = node_id.to_bytes();
    let mut path_key = [0u8; 32];
    path_key.copy_from_slice(&raw[..32]);
    let target_depth = node_id.depth();
    for d in 0..target_depth {
        let b = usize::from(select_branch(d, &path_key));
        match cur {
            SparseNode::Inner(children) => {
                cur = &mut children[b];
            }
            _ => {
                return Err(SHAMapError::InvalidProof(format!(
                    "parent at depth {d} is not expanded for node_id depth {target_depth}"
                )));
            }
        }
    }
    Ok(cur)
}

fn min_leaf_rec(
    node: &SparseNode,
    node_id: SHAMapNodeID,
) -> Result<Option<[u8; 32]>, SHAMapNodeID> {
    match node {
        SparseNode::Empty => Ok(None),
        SparseNode::Stub(_) => Err(node_id),
        SparseNode::Leaf { key, .. } => Ok(Some(*key)),
        SparseNode::Inner(children) => {
            for (b, ch) in children.iter().enumerate() {
                if !matches!(ch, SparseNode::Empty) {
                    let child_id = node_id.child(b as u8).unwrap_or(node_id);
                    if let Some(k) = min_leaf_rec(ch, child_id)? {
                        return Ok(Some(k));
                    }
                }
            }
            Ok(None)
        }
    }
}

fn succ_rec(
    node: &SparseNode,
    depth: u8,
    node_id: SHAMapNodeID,
    key: &[u8; 32],
) -> Result<Option<[u8; 32]>, SHAMapNodeID> {
    match node {
        SparseNode::Empty => Ok(None),
        SparseNode::Stub(_) => Err(node_id),
        SparseNode::Leaf { key: k, .. } => Ok(if k > key { Some(*k) } else { None }),
        SparseNode::Inner(children) => {
            if depth >= MAX_DEPTH {
                return Ok(None);
            }
            let start = usize::from(select_branch(depth, key));
            // 1. Search the matching branch first.
            let child_id = node_id.child(start as u8).unwrap_or(node_id);
            if let Some(found) = succ_rec(&children[start], depth + 1, child_id, key)? {
                return Ok(Some(found));
            }
            // 2. Otherwise take the minimum leaf in the first non-empty branch > start.
            for (b, ch) in children.iter().enumerate().skip(start + 1) {
                if !matches!(ch, SparseNode::Empty) {
                    let next_id = node_id.child(b as u8).unwrap_or(node_id);
                    if let Some(found) = min_leaf_rec(ch, next_id)? {
                        return Ok(Some(found));
                    }
                }
            }
            Ok(None)
        }
    }
}

fn upsert_rec(
    node: &mut SparseNode,
    key: [u8; 32],
    data: Vec<u8>,
    depth: u8,
) -> Result<bool, SHAMapError> {
    match node {
        SparseNode::Empty => {
            if depth == 0 {
                *node = SparseNode::empty_inner();
                let SparseNode::Inner(children) = node else {
                    unreachable!()
                };
                children[usize::from(select_branch(0, &key))] = SparseNode::Leaf { key, data };
            } else {
                *node = SparseNode::Leaf { key, data };
            }
            Ok(true)
        }
        SparseNode::Stub(_) => Err(SHAMapError::InvalidProof(
            "cannot mutate unexpanded sparse subtree (ingest proof first)".to_owned(),
        )),
        SparseNode::Leaf {
            key: existing_key,
            data: existing_data,
        } => {
            if *existing_key == key {
                *existing_data = data;
                return Ok(false);
            }
            if depth >= MAX_DEPTH {
                return Err(SHAMapError::DepthExceeded);
            }
            // Split leaf into inner node(s) until branches diverge.
            let old_key = *existing_key;
            let old_data = std::mem::take(existing_data);
            *node = SparseNode::empty_inner();
            let SparseNode::Inner(children) = node else {
                unreachable!()
            };
            let old_b = usize::from(select_branch(depth, &old_key));
            let new_b = usize::from(select_branch(depth, &key));
            if old_b != new_b {
                children[old_b] = SparseNode::Leaf {
                    key: old_key,
                    data: old_data,
                };
                children[new_b] = SparseNode::Leaf { key, data };
                Ok(true)
            } else {
                children[old_b] = SparseNode::Leaf {
                    key: old_key,
                    data: old_data,
                };
                upsert_rec(&mut children[old_b], key, data, depth + 1)
            }
        }
        SparseNode::Inner(children) => {
            if depth >= MAX_DEPTH {
                return Err(SHAMapError::DepthExceeded);
            }
            let b = usize::from(select_branch(depth, &key));
            upsert_rec(&mut children[b], key, data, depth + 1)
        }
    }
}

fn remove_rec(
    node: &mut SparseNode,
    key: &[u8; 32],
    depth: u8,
    node_id: SHAMapNodeID,
) -> Result<bool, RemoveErr> {
    match node {
        SparseNode::Empty => Ok(false),
        SparseNode::Stub(_) => Err(RemoveErr::SHAMap(SHAMapError::InvalidProof(
            "cannot remove inside unexpanded sparse subtree (ingest proof first)".to_owned(),
        ))),
        SparseNode::Leaf { key: existing, .. } => {
            if existing == key {
                *node = SparseNode::Empty;
                Ok(true)
            } else {
                Ok(false)
            }
        }
        SparseNode::Inner(children) => {
            if depth >= MAX_DEPTH {
                return Ok(false);
            }
            let b = usize::from(select_branch(depth, key));
            let child_id = node_id.child(b as u8).unwrap_or(node_id);
            let removed = remove_rec(&mut children[b], key, depth + 1, child_id)?;
            if !removed {
                return Ok(false);
            }
            // Collapse if 0 non-empty children, or exactly 1 Leaf child (matching `SHAMap::delete`).
            // If exactly 1 Stub child remains (at depth > 0), we cannot know whether that Stub is
            // a Leaf (which must be lifted) or an Inner node (which stays), so return its NodeID.
            let mut non_empty = 0usize;
            let mut single_leaf_idx = None;
            let mut single_stub_idx = None;
            for (i, ch) in children.iter().enumerate() {
                match ch {
                    SparseNode::Empty => {}
                    SparseNode::Leaf { .. } => {
                        non_empty += 1;
                        single_leaf_idx = Some(i);
                        single_stub_idx = None;
                    }
                    SparseNode::Stub(_) => {
                        non_empty += 1;
                        single_leaf_idx = None;
                        single_stub_idx = if non_empty == 1 { Some(i) } else { None };
                    }
                    SparseNode::Inner(_) => {
                        non_empty += 1;
                        single_leaf_idx = None;
                        single_stub_idx = None;
                    }
                }
            }
            if non_empty == 0 {
                *node = SparseNode::Empty;
            } else if non_empty == 1 && depth > 0 {
                if let Some(idx) = single_leaf_idx {
                    let lifted = std::mem::replace(&mut children[idx], SparseNode::Empty);
                    *node = lifted;
                } else if let Some(stub_idx) = single_stub_idx {
                    let sib_id = node_id.child(stub_idx as u8).unwrap_or(node_id);
                    return Err(RemoveErr::MissingSibling(sib_id));
                }
            }
            Ok(true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SHAMap;
    use xrpl_crypto::sha512_half;

    fn make_key(i: u32) -> [u8; 32] {
        sha512_half(&i.to_be_bytes())
    }

    #[test]
    fn sparse_shamap_matches_full_shamap_bit_for_bit_across_all_mutations() {
        let mut full = SHAMap::new(SHAMapKind::State);
        for i in 0u32..200 {
            let k = make_key(i);
            let val = format!("initial-sle-payload-{i:04}").into_bytes();
            full.upsert(k, val).unwrap();
        }
        let initial_root = full.root_hash();

        let mut sparse = SparseSHAMap::new(SHAMapKind::State, initial_root);
        assert_eq!(sparse.root_hash(), initial_root);

        // 1. Ingest inclusion proofs for 5 existing keys + exclusion proofs for 3 new keys.
        let mod_keys: Vec<[u8; 32]> = (10u32..15).map(make_key).collect();
        let del_keys: Vec<[u8; 32]> = (50u32..53).map(make_key).collect();
        let new_keys: Vec<[u8; 32]> = (500u32..503).map(make_key).collect();

        for k in mod_keys.iter().chain(del_keys.iter()) {
            let proof = full.get_proof_path(k).unwrap();
            let data = sparse.ingest_verified_proof(k, &proof).unwrap();
            assert!(data.is_some());
        }
        for k in &new_keys {
            let proof = full.prove(k).unwrap();
            let data = sparse.ingest_verified_proof(k, &proof.path).unwrap();
            assert!(data.is_none());
        }
        assert_eq!(sparse.root_hash(), full.root_hash());

        // 2. Modify existing keys in both trees -> exact bit-for-bit root hash match.
        for (idx, k) in mod_keys.iter().enumerate() {
            let updated = format!("updated-balance-payload-{idx}").into_bytes();
            full.upsert(*k, updated.clone()).unwrap();
            sparse.upsert(*k, updated).unwrap();
            assert_eq!(sparse.root_hash(), full.root_hash());
        }

        // 3. Insert brand-new keys (both empty-branch & leaf-split) -> exact root hash match.
        for (idx, k) in new_keys.iter().enumerate() {
            let created = format!("created-sle-payload-{idx}").into_bytes();
            full.upsert(*k, created.clone()).unwrap();
            sparse.upsert(*k, created).unwrap();
            assert_eq!(sparse.root_hash(), full.root_hash());
        }

        // 4. Delete keys (including inner-node collapse) -> exact root hash match
        //    (or explicit sibling-witness error when an unexpanded Stub is the sole remaining child).
        for k in &del_keys {
            match sparse.remove(k) {
                Ok(true) => {
                    assert!(full.delete(k));
                    assert_eq!(sparse.root_hash(), full.root_hash());
                }
                Err(SHAMapError::InvalidProof(msg)) if msg.contains("sibling witness") => {
                    // Soundness check: never silently diverge when a sibling Stub might be a Leaf.
                }
                other => panic!("unexpected remove result: {other:?}"),
            }
        }
    }

    #[test]
    fn sparse_shamap_succ_and_sibling_delete_match_full_shamap() {
        use std::collections::HashMap;
        let mut full = SHAMap::new(SHAMapKind::State);
        for i in 0u32..120 {
            let k = make_key(i);
            full.upsert(k, format!("val-{i:04}").into_bytes()).unwrap();
        }
        // Index every node by SHAMapNodeID (simulating a P2P peer answering LiAsNode).
        let mut peer_nodes: HashMap<SHAMapNodeID, Vec<u8>> = HashMap::new();
        full.visit_nodes(|info| {
            peer_nodes.insert(info.id, info.prefixed_bytes);
            true
        })
        .unwrap();

        let mut sparse = SparseSHAMap::new(SHAMapKind::State, full.root_hash());

        // 1. Walk `succ` lazily from [0; 32] through 25 consecutive entries, comparing against full.
        let mut cursor = [0u8; 32];
        for _ in 0..25 {
            let expected = full.succ(&cursor, None);
            let actual = loop {
                match sparse.succ(&cursor, None) {
                    Ok(res) => break res,
                    Err(missing_id) => {
                        let prefixed = peer_nodes.get(&missing_id).expect("peer has missing node");
                        let decoded = DecodedNode::from_prefixed_bytes(prefixed).unwrap();
                        sparse.ingest_decoded_node_at(missing_id, decoded).unwrap();
                    }
                }
            };
            assert_eq!(actual, expected);
            let Some(next_k) = actual else { break };
            cursor = next_k;
        }

        // 2. Delete 10 keys, automatically fetching sibling witnesses when needed -> 100% exact root!
        for i in 0u32..10 {
            let k = make_key(i);
            let proof = full.get_proof_path(&k).unwrap();
            sparse.ingest_verified_proof(&k, &proof).unwrap();
            loop {
                match sparse.remove_or_need_sibling(&k).unwrap() {
                    Ok(true) => break,
                    Ok(false) => panic!("key should exist"),
                    Err(sib_id) => {
                        let prefixed = peer_nodes.get(&sib_id).expect("peer has sibling node");
                        let decoded = DecodedNode::from_prefixed_bytes(prefixed).unwrap();
                        sparse.ingest_decoded_node_at(sib_id, decoded).unwrap();
                    }
                }
            }
            assert!(full.delete(&k));
            assert_eq!(sparse.root_hash(), full.root_hash());
        }
    }

    #[test]
    fn sparse_shamap_depth_64_and_empty_root_min0() {
        // 1. Empty root + single insert must hash as MIN\0, matching full SHAMap.
        let mut full = SHAMap::new(SHAMapKind::State);
        let mut sparse = SparseSHAMap::new(SHAMapKind::State, [0u8; 32]);
        let k1 = [0xAAu8; 32];
        full.upsert(k1, b"v1".to_vec()).unwrap();
        sparse.upsert(k1, b"v1".to_vec()).unwrap();
        assert_eq!(sparse.root_hash(), full.root_hash());

        // 2. Two keys differing only in the 64th nibble place leaves at depth == MAX_DEPTH (64).
        let mut k2 = k1;
        k2[31] = 0xAB;
        full.upsert(k2, b"v2".to_vec()).unwrap();
        sparse.upsert(k2, b"v2".to_vec()).unwrap();
        assert_eq!(sparse.root_hash(), full.root_hash());
        assert_eq!(sparse.get(&k1).unwrap(), Some(&b"v1"[..]));
        assert_eq!(sparse.get(&k2).unwrap(), Some(&b"v2"[..]));

        // Update and remove at depth 64.
        full.upsert(k1, b"v1-new".to_vec()).unwrap();
        sparse.upsert(k1, b"v1-new".to_vec()).unwrap();
        assert_eq!(sparse.root_hash(), full.root_hash());
        assert_eq!(sparse.get(&k1).unwrap(), Some(&b"v1-new"[..]));

        assert!(full.delete(&k1));
        assert!(sparse.remove(&k1).unwrap());
        assert_eq!(sparse.root_hash(), full.root_hash());
        assert_eq!(sparse.get(&k1).unwrap(), None);
        assert_eq!(sparse.get(&k2).unwrap(), Some(&b"v2"[..]));
    }

    #[test]
    fn sparse_shamap_upsert_rejects_empty_leaf_payload() {
        for kind in [
            SHAMapKind::State,
            SHAMapKind::TransactionNoMeta,
            SHAMapKind::TransactionWithMeta,
        ] {
            let mut sparse = SparseSHAMap::new(kind, [0u8; 32]);
            let k1 = [0x11u8; 32];
            sparse.upsert(k1, vec![0xBB; 12]).unwrap();
            let root_before = sparse.root_hash();

            let k2 = [0x22u8; 32];
            assert!(matches!(
                sparse.upsert(k2, Vec::new()),
                Err(SHAMapError::InvalidState(_))
            ));
            assert!(matches!(
                sparse.upsert(k1, Vec::new()),
                Err(SHAMapError::InvalidState(_))
            ));
            assert_eq!(sparse.root_hash(), root_before);
            assert_eq!(sparse.get(&k1).unwrap(), Some(&[0xBB; 12][..]));
            assert_eq!(sparse.get(&k2).unwrap(), None);
        }
    }
}
