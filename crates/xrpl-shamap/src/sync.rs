//! Partial tree synchronization and `get_node_fat` wire helpers for `xrpl-nodestore`
//! and `xrpl-overlay`.

use std::collections::VecDeque;
use std::sync::Arc;

use crate::error::SHAMapError;
use crate::map::{SHAMap, SHAMapState};
use crate::node::{BranchSlot, DecodedNode, InnerNode, LeafNode, TreeNode};
use crate::node_id::{select_branch, SHAMapNodeID, MAX_DEPTH};

impl SHAMap {
    /// Returns `true` when this map has no missing/unloaded nodes (including an empty
    /// map initialized with `root_hash == [0u8; 32]`).
    #[must_use]
    pub fn is_complete(&self) -> bool {
        if self.is_syncing() {
            let root_needed =
                self.expected_root_hash.is_some_and(|h| h != [0u8; 32]) && self.root.is_empty();
            if root_needed {
                return false;
            }
        }
        !has_unloaded_nodes(&self.root)
    }

    /// Returns up to `max` missing `(SHAMapNodeID, expected_hash)` pairs needed to
    /// complete this map (in breadth-first order).
    #[must_use]
    pub fn missing_nodes(&self, max: usize) -> Vec<(SHAMapNodeID, [u8; 32])> {
        if max == 0 {
            return Vec::new();
        }
        if self.is_syncing() && self.root.is_empty() {
            if let Some(expected) = self.expected_root_hash {
                if expected != [0u8; 32] {
                    return vec![(SHAMapNodeID::root(), expected)];
                }
            }
            return Vec::new();
        }

        let mut missing = Vec::new();
        let mut queue: VecDeque<(SHAMapNodeID, &InnerNode)> = VecDeque::new();
        queue.push_back((SHAMapNodeID::root(), &self.root));

        while let Some((id, inner)) = queue.pop_front() {
            for (branch, slot) in inner.branches.iter().enumerate() {
                let Ok(child_id) = id.child(branch as u8) else {
                    continue;
                };
                match slot {
                    BranchSlot::Empty => {}
                    BranchSlot::Unloaded(hash) => {
                        missing.push((child_id, *hash));
                        if missing.len() >= max {
                            return missing;
                        }
                    }
                    BranchSlot::Loaded(node) => {
                        if let TreeNode::Inner(child_inner) = &**node {
                            queue.push_back((child_id, child_inner));
                        }
                    }
                }
            }
        }

        missing
    }

    /// Hydrates the root inner node of a syncing [`SHAMap`] from wire bytes (`kWireTypeInner`
    /// or `kWireTypeCompressedInner`).
    pub fn add_root_node_wire(&mut self, wire_bytes: &[u8]) -> Result<(), SHAMapError> {
        let decoded = DecodedNode::from_wire_bytes(wire_bytes)?;
        self.apply_root_node(decoded)
    }

    /// Hydrates the root inner node of a syncing [`SHAMap`] from `NodeStore`-prefixed bytes
    /// (`MIN\0`).
    pub fn add_root_node_prefixed(&mut self, prefixed_bytes: &[u8]) -> Result<(), SHAMapError> {
        let decoded = DecodedNode::from_prefixed_bytes(prefixed_bytes)?;
        self.apply_root_node(decoded)
    }

    /// Hydrates a known node at `id` inside a syncing [`SHAMap`] from wire bytes.
    pub fn add_known_node_wire(
        &mut self,
        id: &SHAMapNodeID,
        wire_bytes: &[u8],
    ) -> Result<(), SHAMapError> {
        let decoded = DecodedNode::from_wire_bytes(wire_bytes)?;
        self.apply_known_node(id, decoded)
    }

    /// Hydrates a known node at `id` inside a syncing [`SHAMap`] from `NodeStore`-prefixed bytes.
    pub fn add_known_node_prefixed(
        &mut self,
        id: &SHAMapNodeID,
        prefixed_bytes: &[u8],
    ) -> Result<(), SHAMapError> {
        let decoded = DecodedNode::from_prefixed_bytes(prefixed_bytes)?;
        self.apply_known_node(id, decoded)
    }

    fn apply_root_node(&mut self, decoded: DecodedNode) -> Result<(), SHAMapError> {
        if self.is_immutable() {
            return Err(SHAMapError::Immutable);
        }
        if !self.is_syncing() || !self.root.is_empty() {
            return Err(SHAMapError::InvalidState(
                "add_root_node requires an empty syncing SHAMap",
            ));
        }
        let expected = self.expected_root_hash.ok_or(SHAMapError::InvalidState(
            "add_root_node requires a syncing SHAMap",
        ))?;
        let actual = decoded.hash();
        if actual != expected {
            return Err(SHAMapError::HashMismatch { expected, actual });
        }
        let DecodedNode::Inner { child_hashes, .. } = decoded else {
            return Err(SHAMapError::InvalidState(
                "root SHAMap node must be an InnerNode",
            ));
        };
        let root = InnerNode::from_child_hashes(&child_hashes);
        let _ = root.cached_hash.set(actual);
        self.root = Arc::new(root);
        self.maybe_finish_sync();
        Ok(())
    }

    fn apply_known_node(
        &mut self,
        id: &SHAMapNodeID,
        decoded: DecodedNode,
    ) -> Result<(), SHAMapError> {
        if self.is_immutable() {
            return Err(SHAMapError::Immutable);
        }
        if id.is_root() {
            if self.root.is_empty() && self.expected_root_hash.is_some() {
                return self.apply_root_node(decoded);
            }
            let expected = self.root_hash();
            let actual = decoded.hash();
            if actual != expected {
                return Err(SHAMapError::HashMismatch { expected, actual });
            }
            return Ok(());
        }

        if self.is_syncing() && self.root.is_empty() {
            return Err(SHAMapError::InvalidState(
                "root node must be added before child nodes",
            ));
        }

        let target_depth = id.depth();
        insert_synced_node(&mut self.root, 0, id, target_depth, self.kind, decoded)?;
        self.maybe_finish_sync();
        Ok(())
    }

    fn maybe_finish_sync(&mut self) {
        if self.is_syncing() && self.is_complete() {
            self.state = SHAMapState::Modifying;
        }
    }

    /// Serializes the node at `wanted` and optionally its subtree descendants up to
    /// `depth` levels as `(SHAMapNodeID, wire_bytes)` pairs for `TMLedgerData`.
    pub fn get_node_fat(
        &self,
        wanted: &SHAMapNodeID,
        depth: u32,
        fat_leaves: bool,
    ) -> Result<Vec<(SHAMapNodeID, Vec<u8>)>, SHAMapError> {
        if self.root.is_empty() {
            return Ok(Vec::new());
        }
        let mut cur_id = SHAMapNodeID::root();
        let mut cur_inner: &InnerNode = &self.root;

        if wanted.is_root() {
            let mut out = Vec::new();
            collect_fat_inner(cur_id, cur_inner, depth, fat_leaves, &mut out)?;
            return Ok(out);
        }

        for d in 0..wanted.depth() {
            let branch = select_branch(d, wanted.node_id());
            cur_id = cur_id.child(branch)?;
            match &cur_inner.branches[branch as usize] {
                BranchSlot::Empty => return Ok(Vec::new()),
                BranchSlot::Unloaded(hash) => {
                    return Err(SHAMapError::MissingNode { hash: *hash });
                }
                BranchSlot::Loaded(node) => match &**node {
                    TreeNode::Leaf(leaf) => {
                        if d + 1 == wanted.depth() && cur_id.is_prefix_of(&leaf.key) {
                            return Ok(vec![(cur_id, leaf.serialize_for_wire())]);
                        }
                        return Ok(Vec::new());
                    }
                    TreeNode::Inner(child_inner) => {
                        if d + 1 == wanted.depth() {
                            let mut out = Vec::new();
                            collect_fat_inner(cur_id, child_inner, depth, fat_leaves, &mut out)?;
                            return Ok(out);
                        }
                        cur_inner = child_inner;
                    }
                },
            }
        }

        Ok(Vec::new())
    }
}

fn has_unloaded_nodes(inner: &InnerNode) -> bool {
    for slot in &inner.branches {
        match slot {
            BranchSlot::Empty => {}
            BranchSlot::Unloaded(_) => return true,
            BranchSlot::Loaded(node) => {
                if let TreeNode::Inner(child) = &**node {
                    if has_unloaded_nodes(child) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn insert_synced_node(
    inner: &mut Arc<InnerNode>,
    depth: u8,
    id: &SHAMapNodeID,
    target_depth: u8,
    expected_kind: crate::node::SHAMapKind,
    decoded: DecodedNode,
) -> Result<(), SHAMapError> {
    let branch = select_branch(depth, id.node_id()) as usize;
    if depth + 1 == target_depth {
        let expected = match &inner.branches[branch] {
            BranchSlot::Empty => {
                return Err(SHAMapError::InvalidState(
                    "target branch in parent inner node is empty",
                ));
            }
            BranchSlot::Unloaded(h) => *h,
            BranchSlot::Loaded(existing) => {
                let actual = decoded.hash();
                if existing.hash() == actual {
                    return Ok(());
                }
                return Err(SHAMapError::HashMismatch {
                    expected: existing.hash(),
                    actual,
                });
            }
        };

        let actual = decoded.hash();
        if actual != expected {
            return Err(SHAMapError::HashMismatch { expected, actual });
        }

        let tree_node = match decoded {
            DecodedNode::Inner { child_hashes, hash } => {
                if target_depth >= MAX_DEPTH {
                    return Err(SHAMapError::DepthExceeded);
                }
                let node = InnerNode::from_child_hashes(&child_hashes);
                let _ = node.cached_hash.set(hash);
                Arc::new(TreeNode::Inner(Arc::new(node)))
            }
            DecodedNode::Leaf {
                kind,
                key,
                data,
                hash,
            } => {
                if kind != expected_kind {
                    return Err(SHAMapError::InvalidState(
                        "synced leaf kind does not match SHAMapKind",
                    ));
                }
                if !id.is_prefix_of(&key) {
                    return Err(SHAMapError::InvalidState(
                        "synced leaf key does not match target SHAMapNodeID prefix",
                    ));
                }
                Arc::new(TreeNode::Leaf(Arc::new(LeafNode {
                    kind,
                    key,
                    data,
                    hash,
                })))
            }
        };

        InnerNode::make_mut(inner).branches[branch] = BranchSlot::Loaded(tree_node);
        return Ok(());
    }

    match &inner.branches[branch] {
        BranchSlot::Empty => Err(SHAMapError::InvalidState(
            "ancestor branch is empty during sync",
        )),
        BranchSlot::Unloaded(h) => Err(SHAMapError::MissingNode { hash: *h }),
        BranchSlot::Loaded(node) => match &**node {
            TreeNode::Leaf(_) => Err(SHAMapError::InvalidState(
                "ancestor slot is a leaf during sync",
            )),
            TreeNode::Inner(_) => {
                let inner_mut = InnerNode::make_mut(inner);
                let BranchSlot::Loaded(child_arc) = &mut inner_mut.branches[branch] else {
                    unreachable!("checked Loaded");
                };
                let TreeNode::Inner(child_inner) = Arc::make_mut(child_arc) else {
                    unreachable!("checked Inner");
                };
                insert_synced_node(
                    child_inner,
                    depth + 1,
                    id,
                    target_depth,
                    expected_kind,
                    decoded,
                )
            }
        },
    }
}

fn collect_fat_inner(
    id: SHAMapNodeID,
    inner: &InnerNode,
    depth: u32,
    fat_leaves: bool,
    out: &mut Vec<(SHAMapNodeID, Vec<u8>)>,
) -> Result<(), SHAMapError> {
    out.push((id, inner.serialize_for_wire()));
    if depth == 0 {
        return Ok(());
    }
    let single_child = inner.branch_count() == 1;
    let next_depth = if single_child { depth } else { depth - 1 };

    for (branch, slot) in inner.branches.iter().enumerate() {
        match slot {
            BranchSlot::Empty => {}
            BranchSlot::Unloaded(hash) => {
                return Err(SHAMapError::MissingNode { hash: *hash });
            }
            BranchSlot::Loaded(child) => {
                let child_id = id.child(branch as u8)?;
                match &**child {
                    TreeNode::Leaf(leaf) => {
                        if fat_leaves {
                            out.push((child_id, leaf.serialize_for_wire()));
                        }
                    }
                    TreeNode::Inner(child_inner) => {
                        collect_fat_inner(child_id, child_inner, next_depth, fat_leaves, out)?;
                    }
                }
            }
        }
    }
    Ok(())
}
