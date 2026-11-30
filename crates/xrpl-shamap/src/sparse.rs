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
use crate::node_id::{select_branch, BRANCH_FACTOR, MAX_DEPTH};
use crate::proof::{SHAMapProof, SHAMapProofOutcome};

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
        for depth in 0..MAX_DEPTH {
            match cur {
                SparseNode::Empty => return Ok(None),
                SparseNode::Stub(_) => {
                    return Err(SHAMapError::InvalidProof(
                        "key falls inside unexpanded sparse subtree (witness required)".to_owned(),
                    ));
                }
                SparseNode::Leaf { key: k, data } => {
                    return Ok(if k == key {
                        Some(data.as_slice())
                    } else {
                        None
                    });
                }
                SparseNode::Inner(children) => {
                    cur = &children[usize::from(select_branch(depth, key))];
                }
            }
        }
        Ok(None)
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
        if expected_root == [0u8; 32] && path.is_empty() {
            return Ok(None);
        }

        // 1. Verify inclusion or either exclusion proof against `expected_root`.
        let inc = SHAMapProof {
            kind: self.kind,
            key: *key,
            path: path.to_vec(),
            outcome: SHAMapProofOutcome::Included,
        };
        let leaf_data = match inc.verify(&expected_root) {
            Ok(Some(data)) => Some(data),
            _ => {
                let empty_ex = SHAMapProof {
                    kind: self.kind,
                    key: *key,
                    path: path.to_vec(),
                    outcome: SHAMapProofOutcome::ExcludedEmptyBranch,
                };
                if empty_ex.verify(&expected_root).is_ok() {
                    None
                } else {
                    let div_ok = path
                        .first()
                        .and_then(|blob| match DecodedNode::from_wire_bytes(blob).ok()? {
                            DecodedNode::Leaf { key: found_key, .. } if found_key != *key => {
                                let div = SHAMapProof {
                                    kind: self.kind,
                                    key: *key,
                                    path: path.to_vec(),
                                    outcome: SHAMapProofOutcome::ExcludedDivergentLeaf {
                                        found_key,
                                    },
                                };
                                div.verify(&expected_root).ok()
                            }
                            _ => None,
                        });
                    if div_ok.is_some() {
                        None
                    } else {
                        return Err(SHAMapError::InvalidProof(
                            "proof path failed verification against sparse root_hash".to_owned(),
                        ));
                    }
                }
            }
        };

        // 2. Decode path from root (last element) down to terminal node (first element) and merge.
        let mut decoded_root_to_leaf = Vec::with_capacity(path.len());
        for blob in path.iter().rev() {
            decoded_root_to_leaf.push(DecodedNode::from_wire_bytes(blob)?);
        }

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
        let removed = remove_rec(&mut candidate, key, 0)?;
        self.root = candidate;
        if removed {
            self.ingested_leaves = self.ingested_leaves.saturating_sub(1);
        }
        Ok(removed)
    }
}

fn upsert_rec(
    node: &mut SparseNode,
    key: [u8; 32],
    data: Vec<u8>,
    depth: u8,
) -> Result<bool, SHAMapError> {
    if depth >= MAX_DEPTH {
        return Err(SHAMapError::DepthExceeded);
    }
    match node {
        SparseNode::Empty => {
            *node = SparseNode::Leaf { key, data };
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
            let b = usize::from(select_branch(depth, &key));
            upsert_rec(&mut children[b], key, data, depth + 1)
        }
    }
}

fn remove_rec(node: &mut SparseNode, key: &[u8; 32], depth: u8) -> Result<bool, SHAMapError> {
    if depth >= MAX_DEPTH {
        return Ok(false);
    }
    match node {
        SparseNode::Empty => Ok(false),
        SparseNode::Stub(_) => Err(SHAMapError::InvalidProof(
            "cannot remove inside unexpanded sparse subtree (ingest proof first)".to_owned(),
        )),
        SparseNode::Leaf { key: existing, .. } => {
            if existing == key {
                *node = SparseNode::Empty;
                Ok(true)
            } else {
                Ok(false)
            }
        }
        SparseNode::Inner(children) => {
            let b = usize::from(select_branch(depth, key));
            let removed = remove_rec(&mut children[b], key, depth + 1)?;
            if !removed {
                return Ok(false);
            }
            // Collapse if 0 non-empty children, or exactly 1 Leaf child (matching `SHAMap::delete`).
            // If exactly 1 Stub child remains (at depth > 0), we cannot know whether that Stub is
            // a Leaf (which must be lifted) or an Inner node (which stays), so require its witness
            // rather than silently producing a divergent root hash.
            let mut non_empty = 0usize;
            let mut single_leaf_idx = None;
            let mut single_stub = false;
            for (i, ch) in children.iter().enumerate() {
                match ch {
                    SparseNode::Empty => {}
                    SparseNode::Leaf { .. } => {
                        non_empty += 1;
                        single_leaf_idx = Some(i);
                        single_stub = false;
                    }
                    SparseNode::Stub(_) => {
                        non_empty += 1;
                        single_leaf_idx = None;
                        single_stub = non_empty == 1;
                    }
                    SparseNode::Inner(_) => {
                        non_empty += 1;
                        single_leaf_idx = None;
                        single_stub = false;
                    }
                }
            }
            if non_empty == 0 {
                *node = SparseNode::Empty;
            } else if non_empty == 1 && depth > 0 {
                if let Some(idx) = single_leaf_idx {
                    let lifted = std::mem::replace(&mut children[idx], SparseNode::Empty);
                    *node = lifted;
                } else if single_stub {
                    return Err(SHAMapError::InvalidProof(
                        "sibling witness required to determine inner-node collapse on delete"
                            .to_owned(),
                    ));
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
}
