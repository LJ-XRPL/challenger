//! Merkle inclusion & exclusion proofs compatible with `rippled::SHAMap::getProofPath`
//! and `verifyProofPath`.

use serde::{Deserialize, Serialize};

use crate::error::SHAMapError;
use crate::map::SHAMap;
use crate::node::{BranchSlot, DecodedNode, InnerNode, SHAMapKind};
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
        verify_proof_path(
            root_hash,
            &self.key,
            &self.path,
            Some(self.kind),
            &self.outcome,
        )
    }
}

fn verify_proof_path(
    root_hash: &[u8; 32],
    key: &[u8; 32],
    path: &[Vec<u8>],
    expected_kind: Option<SHAMapKind>,
    outcome: &SHAMapProofOutcome,
) -> Result<Option<Vec<u8>>, SHAMapError> {
    verify_and_decode_proof_path(root_hash, key, path, expected_kind, Some(outcome))
        .map(|(data, _)| data)
}

pub(crate) fn verify_and_decode_proof_path(
    root_hash: &[u8; 32],
    key: &[u8; 32],
    path: &[Vec<u8>],
    expected_kind: Option<SHAMapKind>,
    expected_outcome: Option<&SHAMapProofOutcome>,
) -> Result<(Option<Vec<u8>>, Vec<DecodedNode>), SHAMapError> {
    if *root_hash == [0u8; 32] {
        if path.is_empty()
            && expected_outcome.is_none_or(|o| *o == SHAMapProofOutcome::ExcludedEmptyBranch)
        {
            return Ok((None, Vec::new()));
        }
        return Err(SHAMapError::InvalidProof(
            "non-empty path or non-empty outcome for zero root hash".to_owned(),
        ));
    }

    if path.is_empty() || path.len() > (MAX_DEPTH as usize + 1) {
        return Err(SHAMapError::InvalidProof(format!(
            "invalid proof path length: {}",
            path.len()
        )));
    }

    let mut expected_hash = *root_hash;
    let mut depth: u8 = 0;
    let total = path.len();
    let mut decoded_nodes = Vec::with_capacity(total);

    for (idx, blob) in path.iter().rev().enumerate() {
        let is_last = idx + 1 == total;
        let decoded = DecodedNode::from_wire_bytes(blob)
            .map_err(|e| SHAMapError::InvalidProof(e.to_string()))?;

        if decoded.hash() != expected_hash {
            return Err(SHAMapError::InvalidProof(
                "proof node hash mismatch".to_owned(),
            ));
        }

        match &decoded {
            DecodedNode::Inner { child_hashes, .. } => {
                if depth >= MAX_DEPTH {
                    return Err(SHAMapError::InvalidProof(
                        "inner node at maximum leaf depth".to_owned(),
                    ));
                }
                let branch = select_branch(depth, key) as usize;
                let next_hash = child_hashes[branch];
                if is_last {
                    if next_hash == [0u8; 32]
                        && expected_outcome
                            .is_none_or(|o| *o == SHAMapProofOutcome::ExcludedEmptyBranch)
                    {
                        decoded_nodes.push(decoded);
                        return Ok((None, decoded_nodes));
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
                decoded_nodes.push(decoded);
            }
            DecodedNode::Leaf {
                kind,
                key: leaf_key,
                data,
                ..
            } => {
                if depth == 0 {
                    return Err(SHAMapError::InvalidProof(
                        "root node cannot be a leaf".to_owned(),
                    ));
                }
                if expected_kind.is_some_and(|k| k != *kind) {
                    return Err(SHAMapError::InvalidProof(
                        "proof leaf kind mismatch".to_owned(),
                    ));
                }
                if !is_last {
                    return Err(SHAMapError::InvalidProof(
                        "trailing proof blobs after leaf node".to_owned(),
                    ));
                }
                let leaf_data = match expected_outcome {
                    Some(SHAMapProofOutcome::Included) => {
                        if *leaf_key != *key {
                            return Err(SHAMapError::InvalidProof(
                                "leaf key does not match target key".to_owned(),
                            ));
                        }
                        Some(data.clone())
                    }
                    Some(SHAMapProofOutcome::ExcludedDivergentLeaf { found_key }) => {
                        if *leaf_key != *found_key || *leaf_key == *key {
                            return Err(SHAMapError::InvalidProof(
                                "divergent leaf exclusion key mismatch".to_owned(),
                            ));
                        }
                        let prefix = SHAMapNodeID::new(depth, *key)?;
                        if !prefix.is_prefix_of(leaf_key) {
                            return Err(SHAMapError::InvalidProof(
                                "divergent leaf does not share traversed prefix".to_owned(),
                            ));
                        }
                        None
                    }
                    Some(SHAMapProofOutcome::ExcludedEmptyBranch) => {
                        return Err(SHAMapError::InvalidProof(
                            "expected empty-branch exclusion but proof ended at leaf".to_owned(),
                        ));
                    }
                    None => {
                        if *leaf_key == *key {
                            Some(data.clone())
                        } else {
                            let prefix = SHAMapNodeID::new(depth, *key)?;
                            if !prefix.is_prefix_of(leaf_key) {
                                return Err(SHAMapError::InvalidProof(
                                    "divergent leaf does not share traversed prefix".to_owned(),
                                ));
                            }
                            None
                        }
                    }
                };
                decoded_nodes.push(decoded);
                return Ok((leaf_data, decoded_nodes));
            }
        }
    }

    Err(SHAMapError::InvalidProof(
        "proof failed to terminate cleanly".to_owned(),
    ))
}

impl SHAMap {
    /// Generates a `rippled`-compatible leaf-to-root inclusion proof (`Vec<Vec<u8>>`
    /// of wire-serialized nodes) for `key`, or `None` if `key` is absent or an
    /// unloaded sync branch is hit.
    #[must_use]
    pub fn get_proof_path(&self, key: &[u8; 32]) -> Option<Vec<Vec<u8>>> {
        let proof = self.prove(key).ok()?;
        (proof.outcome == SHAMapProofOutcome::Included).then_some(proof.path)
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
                    return Err(SHAMapError::MissingNode { hash: **hash });
                }
                BranchSlot::Leaf(leaf) => {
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
                BranchSlot::Inner(child) => {
                    inner = child;
                    depth += 1;
                }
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
    verify_proof_path(root_hash, key, path, None, &SHAMapProofOutcome::Included)?.ok_or_else(|| {
        SHAMapError::InvalidProof("proof path did not end at a leaf node".to_owned())
    })
}

/// Verifies a `rippled`-compatible leaf-to-root wire inclusion proof (`verifyProofPath`).
#[must_use]
pub fn verify_proof(root_hash: &[u8; 32], key: &[u8; 32], path: &[Vec<u8>]) -> bool {
    verify_proof_extract(root_hash, key, path).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::LeafNode;

    #[test]
    fn reject_depth_zero_leaf_proof() {
        let key = [0x11u8; 32];
        let leaf = LeafNode::new(SHAMapKind::State, key, vec![0xAA; 16]);
        let leaf_wire = leaf.serialize_for_wire();
        let forged_root = leaf.hash;

        // `verify_proof_extract` must reject a depth-0 leaf-as-root proof.
        assert!(matches!(
            verify_proof_extract(&forged_root, &key, std::slice::from_ref(&leaf_wire)),
            Err(SHAMapError::InvalidProof(_))
        ));
        assert!(!verify_proof(
            &forged_root,
            &key,
            std::slice::from_ref(&leaf_wire)
        ));

        // `SHAMapProof::verify` must also reject a depth-0 leaf-as-root proof.
        let forged_proof = SHAMapProof {
            kind: SHAMapKind::State,
            key,
            path: vec![leaf_wire],
            outcome: SHAMapProofOutcome::Included,
        };
        assert!(matches!(
            forged_proof.verify(&forged_root),
            Err(SHAMapError::InvalidProof(_))
        ));
    }
}
