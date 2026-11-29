//! Mutable & Copy-on-Write (`Arc`) 16-way SHAMap radix Merkle tree operations.

use std::sync::Arc;

use xrpl_crypto::Hash256;

use crate::error::SHAMapError;
use crate::node::{BranchSlot, InnerNode, LeafNode, SHAMapKind, SHAMapNodeType, TreeNode};
use crate::node_id::{select_branch, SHAMapNodeID, BRANCH_FACTOR, MAX_DEPTH};

/// Lifecycle state of a [`SHAMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SHAMapState {
    Modifying,
    Immutable,
    Synching,
}

/// Metadata + NodeStore-prefixed payload emitted while walking a [`SHAMap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SHAMapNodeInfo {
    /// Node kind (`Inner`, `AccountState`, `TransactionNm`, or `TransactionMd`).
    pub node_type: SHAMapNodeType,
    /// Canonical 32-byte node hash.
    pub hash: [u8; 32],
    /// Tree position of this node.
    pub id: SHAMapNodeID,
    /// `NodeStore`-prefixed serialization (`MIN\0`, `MLN\0`, `TXN\0`, or `SND\0`).
    pub prefixed_bytes: Vec<u8>,
}

/// 16-way nibble-indexed radix Merkle tree compatible with `rippled::SHAMap`.
///
/// Cloning or snapshotting is `O(1)` via structural `Arc` sharing; mutations
/// clone only nodes along the modified root-to-leaf path (`O(depth <= 64)`).
#[derive(Debug, Clone)]
pub struct SHAMap {
    pub(crate) kind: SHAMapKind,
    pub(crate) root: Arc<InnerNode>,
    pub(crate) state: SHAMapState,
    pub(crate) expected_root_hash: Option<[u8; 32]>,
}

impl SHAMap {
    /// Creates an empty, mutable `SHAMap` of the given [`SHAMapKind`].
    #[must_use]
    pub fn new(kind: SHAMapKind) -> Self {
        Self {
            kind,
            root: Arc::new(InnerNode::new()),
            state: SHAMapState::Modifying,
            expected_root_hash: None,
        }
    }

    /// Creates a partial `SHAMap` in syncing mode expecting `root_hash`.
    ///
    /// If `root_hash == [0u8; 32]`, the map represents an empty tree and is
    /// immediately complete (`is_complete() == true`).
    #[must_use]
    pub fn new_syncing(kind: SHAMapKind, root_hash: [u8; 32]) -> Self {
        Self {
            kind,
            root: Arc::new(InnerNode::new()),
            state: if root_hash == [0u8; 32] {
                SHAMapState::Modifying
            } else {
                SHAMapState::Synching
            },
            expected_root_hash: Some(root_hash),
        }
    }

    /// Returns an `O(1)` Copy-on-Write mutable fork of this `SHAMap`.
    #[must_use]
    pub fn snapshot(&self) -> Self {
        Self {
            kind: self.kind,
            root: Arc::clone(&self.root),
            state: match self.state {
                SHAMapState::Synching => SHAMapState::Synching,
                SHAMapState::Modifying | SHAMapState::Immutable => SHAMapState::Modifying,
            },
            expected_root_hash: self.expected_root_hash,
        }
    }

    /// Returns an `O(1)` Copy-on-Write immutable snapshot of this `SHAMap`.
    #[must_use]
    pub fn immutable_snapshot(&self) -> Self {
        Self {
            kind: self.kind,
            root: Arc::clone(&self.root),
            state: SHAMapState::Immutable,
            expected_root_hash: self.expected_root_hash,
        }
    }

    /// Marks this map as immutable (rejecting any subsequent mutations).
    pub fn set_immutable(&mut self) {
        self.state = SHAMapState::Immutable;
    }

    /// Returns the [`SHAMapKind`] of this map.
    #[must_use]
    pub const fn kind(&self) -> SHAMapKind {
        self.kind
    }

    /// Returns `true` if this map is immutable.
    #[must_use]
    pub const fn is_immutable(&self) -> bool {
        matches!(self.state, SHAMapState::Immutable)
    }

    /// Returns `true` if this map is still syncing missing nodes.
    #[must_use]
    pub const fn is_syncing(&self) -> bool {
        matches!(self.state, SHAMapState::Synching)
    }

    fn ensure_mutable(&self) -> Result<(), SHAMapError> {
        match self.state {
            SHAMapState::Modifying => Ok(()),
            SHAMapState::Immutable => Err(SHAMapError::Immutable),
            SHAMapState::Synching => {
                Err(SHAMapError::InvalidState("cannot mutate a syncing SHAMap"))
            }
        }
    }

    /// Returns the canonical 32-byte Merkle root hash (`[0u8; 32]` when empty).
    #[must_use]
    pub fn root_hash(&self) -> [u8; 32] {
        self.root.hash()
    }

    /// Returns the canonical root hash wrapped as a [`Hash256`].
    #[must_use]
    pub fn root_hash256(&self) -> Hash256 {
        Hash256(self.root_hash())
    }

    /// Returns `true` if the tree contains no entries (and no unloaded branches).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.root.is_empty()
    }

    /// Counts the number of loaded leaves in the map.
    #[must_use]
    pub fn len(&self) -> usize {
        count_leaves(&self.root)
    }

    /// Inserts a new `(key, data)` leaf into the map, returning
    /// `Err(SHAMapError::DuplicateKey)` if `key` is already present.
    pub fn insert(&mut self, key: [u8; 32], data: Vec<u8>) -> Result<(), SHAMapError> {
        self.ensure_mutable()?;
        let leaf = Arc::new(LeafNode::new(self.kind, key, data));
        insert_into_inner(&mut self.root, 0, leaf)
    }

    /// Inserts a raw serialized transaction into a [`SHAMapKind::TransactionNoMeta`] map,
    /// deriving its key from `sha512_half(TXN\0 || data)` and returning that key.
    pub fn insert_tx(&mut self, data: Vec<u8>) -> Result<[u8; 32], SHAMapError> {
        if self.kind != SHAMapKind::TransactionNoMeta {
            return Err(SHAMapError::InvalidState(
                "insert_tx is only valid on TransactionNoMeta maps",
            ));
        }
        self.ensure_mutable()?;
        let key = crate::node::compute_leaf_hash(SHAMapKind::TransactionNoMeta, &[0u8; 32], &data);
        let leaf = Arc::new(LeafNode {
            kind: SHAMapKind::TransactionNoMeta,
            key,
            data,
            hash: key,
        });
        insert_into_inner(&mut self.root, 0, leaf)?;
        Ok(key)
    }

    /// Updates an existing leaf at `key` with new `data`, returning
    /// `Err(SHAMapError::KeyNotFound)` if `key` is not in the map.
    pub fn update(&mut self, key: [u8; 32], data: Vec<u8>) -> Result<(), SHAMapError> {
        self.ensure_mutable()?;
        match find_leaf(&self.root, 0, &key)? {
            None => Err(SHAMapError::KeyNotFound(Hash256(key))),
            Some(existing) if existing.data == data => Ok(()),
            Some(_) => {
                let leaf = Arc::new(LeafNode::new(self.kind, key, data));
                update_in_inner(&mut self.root, 0, leaf);
                Ok(())
            }
        }
    }

    /// Inserts `(key, data)` if absent or updates its payload if already present.
    ///
    /// Returns `Ok(true)` if a new key was inserted, or `Ok(false)` if an existing key
    /// was updated.
    pub fn upsert(&mut self, key: [u8; 32], data: Vec<u8>) -> Result<bool, SHAMapError> {
        self.ensure_mutable()?;
        match find_leaf(&self.root, 0, &key)? {
            None => {
                let leaf = Arc::new(LeafNode::new(self.kind, key, data));
                insert_into_inner(&mut self.root, 0, leaf)?;
                Ok(true)
            }
            Some(existing) => {
                if existing.data != data {
                    let leaf = Arc::new(LeafNode::new(self.kind, key, data));
                    update_in_inner(&mut self.root, 0, leaf);
                }
                Ok(false)
            }
        }
    }

    /// Alias for [`Self::upsert`].
    pub fn put(&mut self, key: [u8; 32], data: Vec<u8>) -> Result<bool, SHAMapError> {
        self.upsert(key, data)
    }

    /// Deletes `key` from the map, collapsing non-root single-leaf inner nodes.
    ///
    /// Returns `Ok(true)` if removed, `Ok(false)` if absent, or an error if the map
    /// is immutable/syncing or encounters an unloaded subtree.
    pub fn try_delete(&mut self, key: &[u8; 32]) -> Result<bool, SHAMapError> {
        self.ensure_mutable()?;
        if find_leaf(&self.root, 0, key)?.is_none() {
            return Ok(false);
        }
        let _ = delete_from_inner(&mut self.root, 0, key)?;
        Ok(true)
    }

    /// Deletes `key` from the map, returning `true` if the key existed and was removed.
    ///
    /// Returns `false` if the key is absent or if the map cannot be mutated.
    /// Use [`Self::try_delete`] if you need to inspect `Immutable`/`MissingNode` errors.
    pub fn delete(&mut self, key: &[u8; 32]) -> bool {
        self.try_delete(key).unwrap_or(false)
    }

    /// Looks up `key`, returning `Err(SHAMapError::MissingNode)` if an unloaded branch
    /// is encountered along the search path.
    pub fn try_get(&self, key: &[u8; 32]) -> Result<Option<&[u8]>, SHAMapError> {
        Ok(find_leaf(&self.root, 0, key)?.map(|leaf| leaf.data.as_slice()))
    }

    /// Looks up `key` in the map, returning its leaf payload if present.
    #[must_use]
    pub fn get(&self, key: &[u8; 32]) -> Option<&[u8]> {
        self.try_get(key).ok().flatten()
    }

    /// Returns `true` if `key` is present in the map.
    #[must_use]
    pub fn contains_key(&self, key: &[u8; 32]) -> bool {
        self.get(key).is_some()
    }

    /// Iterates over all loaded `(key, data)` leaves in ascending 256-bit key order.
    #[must_use]
    pub fn iter(&self) -> SHAMapIter<'_> {
        SHAMapIter {
            stack: vec![(&self.root, 0)],
        }
    }

    /// Visits every non-empty node in the tree in pre-order DFS (`0..16`), stopping
    /// early if `visitor` returns `false`.
    pub fn visit_nodes(
        &self,
        mut visitor: impl FnMut(SHAMapNodeInfo) -> bool,
    ) -> Result<(), SHAMapError> {
        if self.root.is_empty() {
            return Ok(());
        }
        let _ = visit_inner_nodes(&self.root, SHAMapNodeID::root(), &mut visitor)?;
        Ok(())
    }

    /// Visits all non-empty nodes in `self` that differ from `base` (skipping shared
    /// `Arc` subtrees and equal-hash subtrees in `O(1)`), stopping early if `visitor`
    /// returns `false`.
    pub fn visit_new_nodes(
        &self,
        base: Option<&SHAMap>,
        mut visitor: impl FnMut(SHAMapNodeInfo) -> bool,
    ) -> Result<(), SHAMapError> {
        if self.root.is_empty() {
            return Ok(());
        }
        if let Some(b) = base {
            if self.kind != b.kind {
                return Err(SHAMapError::InvalidState(
                    "cannot diff SHAMaps of different SHAMapKind",
                ));
            }
            if Arc::ptr_eq(&self.root, &b.root) || self.root_hash() == b.root_hash() {
                return Ok(());
            }
            let _ = visit_diff_inners(
                &self.root,
                Some(&b.root),
                SHAMapNodeID::root(),
                &mut visitor,
            )?;
        } else {
            let _ = visit_inner_nodes(&self.root, SHAMapNodeID::root(), &mut visitor)?;
        }
        Ok(())
    }
}

/// Ordered depth-first iterator over `(&[u8; 32], &[u8])` entries of a [`SHAMap`].
pub struct SHAMapIter<'a> {
    stack: Vec<(&'a InnerNode, usize)>,
}

impl<'a> Iterator for SHAMapIter<'a> {
    type Item = (&'a [u8; 32], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        while let Some((inner, next_branch)) = self.stack.last_mut() {
            if *next_branch >= BRANCH_FACTOR {
                self.stack.pop();
                continue;
            }
            let branch = *next_branch;
            *next_branch += 1;
            match &inner.branches[branch] {
                BranchSlot::Empty | BranchSlot::Unloaded(_) => {}
                BranchSlot::Loaded(node) => match &**node {
                    TreeNode::Leaf(leaf) => {
                        return Some((&leaf.key, leaf.data.as_slice()));
                    }
                    TreeNode::Inner(child) => {
                        self.stack.push((child, 0));
                    }
                },
            }
        }
        None
    }
}

impl<'a> IntoIterator for &'a SHAMap {
    type Item = (&'a [u8; 32], &'a [u8]);
    type IntoIter = SHAMapIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

fn count_leaves(inner: &InnerNode) -> usize {
    let mut count = 0usize;
    for slot in &inner.branches {
        if let BranchSlot::Loaded(node) = slot {
            match &**node {
                TreeNode::Leaf(_) => count += 1,
                TreeNode::Inner(child) => count += count_leaves(child),
            }
        }
    }
    count
}

fn find_leaf<'a>(
    mut inner: &'a InnerNode,
    mut depth: u8,
    key: &[u8; 32],
) -> Result<Option<&'a LeafNode>, SHAMapError> {
    loop {
        if depth >= MAX_DEPTH {
            return Err(SHAMapError::DepthExceeded);
        }
        let branch = select_branch(depth, key) as usize;
        match &inner.branches[branch] {
            BranchSlot::Empty => return Ok(None),
            BranchSlot::Unloaded(hash) => return Err(SHAMapError::MissingNode { hash: *hash }),
            BranchSlot::Loaded(node) => match &**node {
                TreeNode::Leaf(leaf) => {
                    if leaf.key == *key {
                        return Ok(Some(leaf));
                    }
                    return Ok(None);
                }
                TreeNode::Inner(child) => {
                    inner = child;
                    depth += 1;
                }
            },
        }
    }
}

fn insert_into_inner(
    inner: &mut Arc<InnerNode>,
    depth: u8,
    leaf: Arc<LeafNode>,
) -> Result<(), SHAMapError> {
    if depth >= MAX_DEPTH {
        return Err(SHAMapError::DepthExceeded);
    }
    let branch = select_branch(depth, &leaf.key) as usize;
    match &inner.branches[branch] {
        BranchSlot::Empty => {
            InnerNode::make_mut(inner).branches[branch] =
                BranchSlot::Loaded(Arc::new(TreeNode::Leaf(leaf)));
            Ok(())
        }
        BranchSlot::Unloaded(hash) => Err(SHAMapError::MissingNode { hash: *hash }),
        BranchSlot::Loaded(existing) => match &**existing {
            TreeNode::Leaf(existing_leaf) => {
                if existing_leaf.key == leaf.key {
                    return Err(SHAMapError::DuplicateKey(Hash256(leaf.key)));
                }
                let existing_clone = Arc::clone(existing_leaf);
                let split_subtree = build_split_subtree(depth + 1, existing_clone, leaf)?;
                InnerNode::make_mut(inner).branches[branch] = BranchSlot::Loaded(split_subtree);
                Ok(())
            }
            TreeNode::Inner(_) => {
                let inner_mut = InnerNode::make_mut(inner);
                let BranchSlot::Loaded(child_node) = &mut inner_mut.branches[branch] else {
                    unreachable!("checked Loaded(Inner)");
                };
                let TreeNode::Inner(child_inner) = Arc::make_mut(child_node) else {
                    unreachable!("checked Inner");
                };
                insert_into_inner(child_inner, depth + 1, leaf)
            }
        },
    }
}

fn build_split_subtree(
    depth: u8,
    a: Arc<LeafNode>,
    b: Arc<LeafNode>,
) -> Result<Arc<TreeNode>, SHAMapError> {
    if depth >= MAX_DEPTH {
        return Err(SHAMapError::DepthExceeded);
    }
    let ba = select_branch(depth, &a.key) as usize;
    let bb = select_branch(depth, &b.key) as usize;
    let mut node = InnerNode::new();
    if ba == bb {
        let child = build_split_subtree(depth + 1, a, b)?;
        node.branches[ba] = BranchSlot::Loaded(child);
    } else {
        node.branches[ba] = BranchSlot::Loaded(Arc::new(TreeNode::Leaf(a)));
        node.branches[bb] = BranchSlot::Loaded(Arc::new(TreeNode::Leaf(b)));
    }
    Ok(Arc::new(TreeNode::Inner(Arc::new(node))))
}

fn update_in_inner(inner: &mut Arc<InnerNode>, depth: u8, leaf: Arc<LeafNode>) {
    let branch = select_branch(depth, &leaf.key) as usize;
    let inner_mut = InnerNode::make_mut(inner);
    match &mut inner_mut.branches[branch] {
        BranchSlot::Loaded(node_arc) => match Arc::make_mut(node_arc) {
            TreeNode::Leaf(_) => {
                inner_mut.branches[branch] = BranchSlot::Loaded(Arc::new(TreeNode::Leaf(leaf)));
            }
            TreeNode::Inner(child_inner) => {
                update_in_inner(child_inner, depth + 1, leaf);
            }
        },
        _ => unreachable!("key existence pre-verified before update"),
    }
}

enum DeleteOutcome {
    Empty,
    SingleLeaf(Arc<LeafNode>),
    Keep,
}

fn only_below(node: &TreeNode) -> Option<Arc<LeafNode>> {
    match node {
        TreeNode::Leaf(leaf) => Some(Arc::clone(leaf)),
        TreeNode::Inner(inner) => {
            let mut sole_branch: Option<&BranchSlot> = None;
            for slot in &inner.branches {
                if !slot.is_empty() {
                    if sole_branch.is_some() {
                        return None;
                    }
                    sole_branch = Some(slot);
                }
            }
            match sole_branch {
                Some(BranchSlot::Loaded(child)) => only_below(child),
                _ => None,
            }
        }
    }
}

fn delete_from_inner(
    inner: &mut Arc<InnerNode>,
    depth: u8,
    key: &[u8; 32],
) -> Result<DeleteOutcome, SHAMapError> {
    let branch = select_branch(depth, key) as usize;
    let inner_mut = InnerNode::make_mut(inner);
    match &mut inner_mut.branches[branch] {
        BranchSlot::Loaded(child_arc) => match Arc::make_mut(child_arc) {
            TreeNode::Leaf(_) => {
                inner_mut.branches[branch] = BranchSlot::Empty;
            }
            TreeNode::Inner(child_inner) => match delete_from_inner(child_inner, depth + 1, key)? {
                DeleteOutcome::Empty => {
                    inner_mut.branches[branch] = BranchSlot::Empty;
                }
                DeleteOutcome::SingleLeaf(leaf) => {
                    inner_mut.branches[branch] = BranchSlot::Loaded(Arc::new(TreeNode::Leaf(leaf)));
                }
                DeleteOutcome::Keep => {}
            },
        },
        _ => unreachable!("key existence pre-verified before delete"),
    }

    if depth == 0 {
        return Ok(DeleteOutcome::Keep);
    }

    let mut non_empty_idx: Option<usize> = None;
    let mut non_empty_count = 0usize;
    for (idx, slot) in inner_mut.branches.iter().enumerate() {
        if !slot.is_empty() {
            non_empty_count += 1;
            non_empty_idx = Some(idx);
            if non_empty_count > 1 {
                return Ok(DeleteOutcome::Keep);
            }
        }
    }

    match non_empty_idx {
        None => Ok(DeleteOutcome::Empty),
        Some(idx) => match &inner_mut.branches[idx] {
            BranchSlot::Loaded(node) => {
                if let Some(leaf) = only_below(node) {
                    Ok(DeleteOutcome::SingleLeaf(leaf))
                } else {
                    Ok(DeleteOutcome::Keep)
                }
            }
            BranchSlot::Unloaded(_) | BranchSlot::Empty => Ok(DeleteOutcome::Keep),
        },
    }
}

fn visit_inner_nodes(
    inner: &InnerNode,
    id: SHAMapNodeID,
    visitor: &mut impl FnMut(SHAMapNodeInfo) -> bool,
) -> Result<bool, SHAMapError> {
    let info = SHAMapNodeInfo {
        node_type: SHAMapNodeType::Inner,
        hash: inner.hash(),
        id,
        prefixed_bytes: inner.serialize_with_prefix(),
    };
    if !visitor(info) {
        return Ok(false);
    }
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
                        let info = SHAMapNodeInfo {
                            node_type: leaf.kind.leaf_node_type(),
                            hash: leaf.hash,
                            id: child_id,
                            prefixed_bytes: leaf.serialize_with_prefix(),
                        };
                        if !visitor(info) {
                            return Ok(false);
                        }
                    }
                    TreeNode::Inner(child_inner) => {
                        if !visit_inner_nodes(child_inner, child_id, visitor)? {
                            return Ok(false);
                        }
                    }
                }
            }
        }
    }
    Ok(true)
}

fn visit_diff_inners(
    inner: &InnerNode,
    base: Option<&InnerNode>,
    id: SHAMapNodeID,
    visitor: &mut impl FnMut(SHAMapNodeInfo) -> bool,
) -> Result<bool, SHAMapError> {
    if let Some(b) = base {
        if inner.hash() == b.hash() {
            return Ok(true);
        }
    }
    let info = SHAMapNodeInfo {
        node_type: SHAMapNodeType::Inner,
        hash: inner.hash(),
        id,
        prefixed_bytes: inner.serialize_with_prefix(),
    };
    if !visitor(info) {
        return Ok(false);
    }
    for (branch, slot) in inner.branches.iter().enumerate() {
        let base_slot = base.map(|b| &b.branches[branch]);
        match slot {
            BranchSlot::Empty => {}
            BranchSlot::Unloaded(hash) => {
                if base_slot.is_some_and(|bs| bs.hash() == *hash) {
                    continue;
                }
                return Err(SHAMapError::MissingNode { hash: *hash });
            }
            BranchSlot::Loaded(child) => {
                if let Some(bs) = base_slot {
                    match bs {
                        BranchSlot::Loaded(b_child)
                            if Arc::ptr_eq(child, b_child) || child.hash() == b_child.hash() =>
                        {
                            continue;
                        }
                        BranchSlot::Unloaded(bh) if child.hash() == *bh => {
                            continue;
                        }
                        _ => {}
                    }
                }
                let child_id = id.child(branch as u8)?;
                match &**child {
                    TreeNode::Leaf(leaf) => {
                        let info = SHAMapNodeInfo {
                            node_type: leaf.kind.leaf_node_type(),
                            hash: leaf.hash,
                            id: child_id,
                            prefixed_bytes: leaf.serialize_with_prefix(),
                        };
                        if !visitor(info) {
                            return Ok(false);
                        }
                    }
                    TreeNode::Inner(child_inner) => {
                        let next_base = match base_slot {
                            Some(BranchSlot::Loaded(b_child)) => match &**b_child {
                                TreeNode::Inner(bi) => Some(&**bi),
                                TreeNode::Leaf(_) => None,
                            },
                            _ => None,
                        };
                        if !visit_diff_inners(child_inner, next_base, child_id, visitor)? {
                            return Ok(false);
                        }
                    }
                }
            }
        }
    }
    Ok(true)
}
