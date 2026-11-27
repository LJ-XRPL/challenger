//! Merkle inclusion & exclusion proofs compatible with `rippled::SHAMap::getProofPath`
//! and `verifyProofPath`.

use serde::{Deserialize, Serialize};

use crate::error::SHAMapError;
use crate::map::SHAMap;
use crate::node::{BranchSlot, DecodedNode, InnerNode, SHAMapKind, TreeNode};
use crate::node_id::{select_branch, SHAMapNodeID, MAX_DEPTH};

/// Outcome recorded in a structured [`SHAMapProof`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SHAMapProofOutcome {
    /// The queried key is present in the tree.
    Included,
    /// The queried key is absent because traversal hit an empty branch.
    ExcludedEmptyBranch,
    /// The queried key is absent because traversal hit a leaf with a different key.
    ExcludedDivergentLeaf {
        /// Key of the differing leaf encountered at termination.
        found_key: [u8; 32],
    },
}

/// Self-contained Merkle inclusion or exclusion proof for a 32-byte key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SHAMapProof {
    /// SHAMap tree kind (`State`, `TransactionNoMeta`, or `TransactionWithMeta`).
    pub kind: SHAMapKind,
    /// Target 32-byte key proved to be included or excluded.
    pub key: [u8; 32],
    /// Wire-serialized nodes ordered from terminal node to root (`path[0]` = terminal,
    /// `path[last]` = root). Empty iff proving exclusion in an empty `[0; 32]` tree.
    pub path: Vec<Vec<u8>>,
    /// Inclusion or exclusion result.
    pub outcome: SHAMapProofOutcome,
}

impl SHAMapProof {
    /// Verifies this proof against `root_hash`.
    ///
    /// - Valid inclusion proof -> returns `Ok(Some(leaf_data))`.
    /// - Valid exclusion proof -> returns `Ok(None)`.
    /// - Invalid, mismatched, truncated, or forged proof -> returns `Err(SHAMapError::InvalidProof)`.
    pub fn verify(&self, root_hash: &[u8; 32]) -> Result<Option<Vec<u8>>, SHAMapError> {
        if *root_hash == [0u8; 32] {
            if self.outcome == SHAMapProofOutcome::ExcludedEmptyBranch && self.path.is_empty() {
                return Ok(None);
            }
            return Err(SHAMapError::InvalidProof(
                "non-empty path or non-empty outcome for zero root hash".to_owned(),
            ));
        }

        if self.path.is_empty() || self.path.len() > (MAX_DEPTH as usize + 1) {
            return Err(SHAMapError::InvalidProof(format!(
                "invalid proof path length: {}",
                self.path.len()
            )));
        }

        let mut expected_hash = *root_hash;
        let mut depth: u8 = 0;
        let total = self.path.len();

        for (idx, blob) in self.path.iter().rev().enumerate() {
            let is_last = idx + 1 == total;
            let decoded = DecodedNode::from_wire_bytes(blob)
                .map_err(|e| SHAMapError::InvalidProof(e.to_string()))?;

            if decoded.hash() != expected_hash {
                return Err(SHAMapError::InvalidProof(
                    "proof node hash mismatch".to_owned(),
                ));
            }

            match decoded {
                DecodedNode::Inner { child_hashes, .. } => {
                    if depth >= MAX_DEPTH {
                        return Err(SHAMapError::InvalidProof(
                            "inner node at maximum leaf depth".to_owned(),
                        ));
                    }
                    let branch = select_branch(depth, &self.key) as usize;
                    let next_hash = child_hashes[branch];
                    if is_last {
                        if self.outcome == SHAMapProofOutcome::ExcludedEmptyBranch
                            && next_hash == [0u8; 32]
                        {
                            return Ok(None);
                        }
                        return Err(SHAMapError::InvalidProof(
                            "proof terminated at inner node without matching empty-branch exclusion"
                                .to_owned(),
                        ));
                    }
                    if next_hash == [0u8; 32] {
                        return Err(SHAMapError::InvalidProof(
                            "non-terminal inner node points to empty branch".to_owned(),
                        ));
                    }
                    expected_hash = next_hash;
                    depth += 1;
                }
                DecodedNode::Leaf {
                    kind,
                    key: leaf_key,
                    data,
                    ..
                } => {
                    if kind != self.kind {
                        return Err(SHAMapError::InvalidProof(
                            "proof leaf kind mismatch".to_owned(),
                        ));
                    }
                    if !is_last {
                        return Err(SHAMapError::InvalidProof(
                            "trailing proof blobs after leaf node".to_owned(),
                        ));
                    }
                    match &self.outcome {
                        SHAMapProofOutcome::Included => {
                            if leaf_key != self.key {
                                return Err(SHAMapError::InvalidProof(
                                    "leaf key does not match target key".to_owned(),
                                ));
                            }
                            return Ok(Some(data));
                        }
                        SHAMapProofOutcome::ExcludedDivergentLeaf { found_key } => {
                            if leaf_key != *found_key || leaf_key == self.key {
                                return Err(SHAMapError::InvalidProof(
                                    "divergent leaf exclusion key mismatch".to_owned(),
                                ));
                            }
                            let prefix = SHAMapNodeID::new(depth, self.key)?;
                            if !prefix.is_prefix_of(&leaf_key) {
                                return Err(SHAMapError::InvalidProof(
                                    "divergent leaf does not share traversed prefix".to_owned(),
                                ));
                            }
                            return Ok(None);
                        }
                        SHAMapProofOutcome::ExcludedEmptyBranch => {
                            return Err(SHAMapError::InvalidProof(
                                "expected empty-branch exclusion but proof ended at leaf"
                                    .to_owned(),
                            ));
                        }
                    }
                }
            }
        }

        Err(SHAMapError::InvalidProof(
            "proof failed to terminate cleanly".to_owned(),
        ))
    }
}

impl SHAMap {
    /// Generates a `rippled`-compatible leaf-to-root inclusion proof (`Vec<Vec<u8>>`
    /// of wire-serialized nodes) for `key`, or `None` if `key` is absent or an
    /// unloaded sync branch is hit.
    #[must_use]
    pub fn get_proof_path(&self, key: &[u8; 32]) -> Option<Vec<Vec<u8>>> {
        if self.root.is_empty() {
            return None;
        }
        let mut stack: Vec<Vec<u8>> = Vec::new();
        let mut inner: &InnerNode = &self.root;
        let mut depth: u8 = 0;

        loop {
            if depth >= MAX_DEPTH {
                return None;
            }
            stack.push(inner.serialize_for_wire());
            let branch = select_branch(depth, key) as usize;
            match &inner.branches[branch] {
                BranchSlot::Empty | BranchSlot::Unloaded(_) => return None,
                BranchSlot::Loaded(node) => match &**node {
                    TreeNode::Leaf(leaf) => {
                        if leaf.key != *key {
                            return None;
                        }
                        stack.push(leaf.serialize_for_wire());
                        stack.reverse();
                        return Some(stack);
                    }
                    TreeNode::Inner(child) => {
                        inner = child;
                        depth += 1;
                    }
                },
            }
        }
    }

    /// Generates a structured Merkle inclusion or exclusion [`SHAMapProof`] for `key`.
    pub fn prove(&self, key: &[u8; 32]) -> Result<SHAMapProof, SHAMapError> {
        if self.root.is_empty() {
            if self.is_syncing() {
                if let Some(expected) = self.expected_root_hash {
                    if expected != [0u8; 32] {
                        return Err(SHAMapError::MissingNode { hash: expected });
                    }
                }
            }
            return Ok(SHAMapProof {
                kind: self.kind,
                key: *key,
                path: Vec::new(),
                outcome: SHAMapProofOutcome::ExcludedEmptyBranch,
            });
        }

        let mut stack: Vec<Vec<u8>> = Vec::new();
        let mut inner: &InnerNode = &self.root;
        let mut depth: u8 = 0;

        loop {
            if depth >= MAX_DEPTH {
                return Err(SHAMapError::DepthExceeded);
            }
            stack.push(inner.serialize_for_wire());
            let branch = select_branch(depth, key) as usize;
            match &inner.branches[branch] {
                BranchSlot::Empty => {
                    stack.reverse();
                    return Ok(SHAMapProof {
                        kind: self.kind,
                        key: *key,
                        path: stack,
                        outcome: SHAMapProofOutcome::ExcludedEmptyBranch,
                    });
                }
                BranchSlot::Unloaded(hash) => {
                    return Err(SHAMapError::MissingNode { hash: *hash });
                }
                BranchSlot::Loaded(node) => match &**node {
                    TreeNode::Leaf(leaf) => {
                        stack.push(leaf.serialize_for_wire());
                        stack.reverse();
                        let outcome = if leaf.key == *key {
                            SHAMapProofOutcome::Included
                        } else {
                            SHAMapProofOutcome::ExcludedDivergentLeaf {
                                found_key: leaf.key,
                            }
                        };
                        return Ok(SHAMapProof {
                            kind: self.kind,
                            key: *key,
                            path: stack,
                            outcome,
                        });
                    }
                    TreeNode::Inner(child) => {
                        inner = child;
                        depth += 1;
                    }
                },
            }
        }
    }
}

/// Verifies a `rippled`-compatible leaf-to-root wire proof path against `root_hash`
/// and `key`, returning the proven leaf payload on success.
pub fn verify_proof_extract(
    root_hash: &[u8; 32],
    key: &[u8; 32],
    path: &[Vec<u8>],
) -> Result<Vec<u8>, SHAMapError> {
    if path.is_empty() || path.len() > (MAX_DEPTH as usize + 1) {
        return Err(SHAMapError::InvalidProof(format!(
            "invalid proof path length: {}",
            path.len()
        )));
    }

    let mut expected_hash = *root_hash;
    let mut depth: u8 = 0;

    for (idx, blob) in path.iter().rev().enumerate() {
        let decoded = DecodedNode::from_wire_bytes(blob)
            .map_err(|e| SHAMapError::InvalidProof(e.to_string()))?;

        if decoded.hash() != expected_hash {
            return Err(SHAMapError::InvalidProof(
                "proof node hash mismatch".to_owned(),
            ));
        }

        match decoded {
            DecodedNode::Inner { child_hashes, .. } => {
                if depth >= MAX_DEPTH {
                    return Err(SHAMapError::InvalidProof(
                        "inner node at leaf depth 64".to_owned(),
                    ));
                }
                let branch = select_branch(depth, key) as usize;
                expected_hash = child_hashes[branch];
                if expected_hash == [0u8; 32] {
                    return Err(SHAMapError::InvalidProof(
                        "empty branch along inclusion proof".to_owned(),
                    ));
                }
                depth += 1;
            }
            DecodedNode::Leaf {
                key: leaf_key,
                data,
                ..
            } => {
                if leaf_key != *key {
                    return Err(SHAMapError::InvalidProof(
                        "proof leaf key mismatch".to_owned(),
                    ));
                }
                if idx + 1 != path.len() {
                    return Err(SHAMapError::InvalidProof(
                        "trailing blobs after leaf in proof path".to_owned(),
                    ));
                }
                return Ok(data);
            }
        }
    }

    Err(SHAMapError::InvalidProof(
        "proof path did not end at a leaf node".to_owned(),
    ))
}

/// Verifies a `rippled`-compatible leaf-to-root wire inclusion proof (`verifyProofPath`).
#[must_use]
pub fn verify_proof(root_hash: &[u8; 32], key: &[u8; 32], path: &[Vec<u8>]) -> bool {
    verify_proof_extract(root_hash, key, path).is_ok()
}
