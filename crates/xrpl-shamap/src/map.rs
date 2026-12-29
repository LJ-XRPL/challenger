//! Mutable & Copy-on-Write (`Arc`) 16-way SHAMap radix Merkle tree operations.

use std::sync::Arc;

use xrpl_crypto::Hash256;

use crate::error::SHAMapError;
use crate::node::{BranchSlot, InnerNode, LeafNode, SHAMapKind, SHAMapNodeType};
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
    pub(crate) root_loaded: bool,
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
            root_loaded: true,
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
            root_loaded: root_hash == [0u8; 32],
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
            root_loaded: self.root_loaded,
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
            root_loaded: self.root_loaded,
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
            SHAMapState::Modifying => {
                if !self.root_loaded {
                    return Err(SHAMapError::InvalidState(
                        "cannot mutate a SHAMap whose root is not loaded",
                    ));
                }
                Ok(())
            }
            SHAMapState::Immutable => Err(SHAMapError::Immutable),
            SHAMapState::Synching => {
                Err(SHAMapError::InvalidState("cannot mutate a syncing SHAMap"))
            }
        }
    }

    /// Returns the expected non-zero root hash if the root has not been installed yet.
    pub(crate) fn unfetched_root_hash(&self) -> Option<[u8; 32]> {
        if !self.root_loaded {
            self.expected_root_hash.filter(|&h| h != [0u8; 32])
        } else {
            None
        }
    }

    pub(crate) fn ensure_root_loaded(&self) -> Result<(), SHAMapError> {
        if let Some(hash) = self.unfetched_root_hash() {
            return Err(SHAMapError::MissingNode { hash });
        }
        Ok(())
    }

    /// Returns the canonical 32-byte Merkle root hash (`[0u8; 32]` when empty).
    #[must_use]
    pub fn root_hash(&self) -> [u8; 32] {
        self.root.hash_parallel()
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
        if data.is_empty() {
            return Err(SHAMapError::InvalidState(
                "SHAMap leaf payload cannot be empty",
            ));
        }
        self.ensure_mutable()?;
        let leaf = Arc::new(LeafNode::new(self.kind, key, data));
        insert_into_inner(&mut self.root, 0, leaf)
    }

    /// Inserts a batch of `(key, data)` leaves using 16-way parallel top-nibble partitioning.
    ///
    /// Leaf hashing (`SHA-512Half`), radix tree insertion, and branch subtree hashing all run
    /// concurrently across the 16 root branches via `rayon`. Atomic on error: if any key is a
    /// duplicate or encounters an unloaded branch, `self` is left unchanged.
    pub fn insert_batch_parallel(
        &mut self,
        entries: Vec<([u8; 32], Vec<u8>)>,
    ) -> Result<(), SHAMapError> {
        self.ensure_mutable()?;
        if entries.iter().any(|(_, v)| v.is_empty()) {
            return Err(SHAMapError::InvalidState(
                "SHAMap leaf payload cannot be empty",
            ));
        }
        if entries.len() < 16 {
            let saved = Arc::clone(&self.root);
            for (k, v) in entries {
                if let Err(err) = self.insert(k, v) {
                    self.root = saved;
                    return Err(err);
                }
            }
            return Ok(());
        }

        let mut buckets: [Vec<([u8; 32], Vec<u8>)>; BRANCH_FACTOR] =
            std::array::from_fn(|_| Vec::new());
        for (k, v) in entries {
            let b = select_branch(0, &k) as usize;
            buckets[b].push((k, v));
        }

        let kind = self.kind;
        let mut new_root = Arc::clone(&self.root);
        let root_mut = InnerNode::make_mut(&mut new_root);
        let slots: [BranchSlot; BRANCH_FACTOR] = std::array::from_fn(|b| {
            std::mem::replace(&mut root_mut.branches[b], BranchSlot::Empty)
        });

        use rayon::prelude::*;
        let updated: Vec<Result<BranchSlot, SHAMapError>> = slots
            .into_par_iter()
            .zip(buckets.into_par_iter())
            .map(|(mut slot, bucket)| {
                if bucket.is_empty() {
                    return Ok(slot);
                }
                for (k, v) in bucket {
                    let leaf = Arc::new(LeafNode::new(kind, k, v));
                    insert_into_branch_slot(&mut slot, 1, leaf)?;
                }
                if let BranchSlot::Inner(ref child) = slot {
                    let _ = child.hash();
                }
                Ok(slot)
            })
            .collect();

        for (b, res) in updated.into_iter().enumerate() {
            root_mut.branches[b] = res?;
        }
        self.root = new_root;
        Ok(())
    }

    /// Inserts a raw serialized transaction into a [`SHAMapKind::TransactionNoMeta`] map,
    /// deriving its key from `sha512_half(TXN\0 || data)` and returning that key.
    pub fn insert_tx(&mut self, data: Vec<u8>) -> Result<[u8; 32], SHAMapError> {
        if self.kind != SHAMapKind::TransactionNoMeta {
            return Err(SHAMapError::InvalidState(
                "insert_tx is only valid on TransactionNoMeta maps",
            ));
        }
        if data.is_empty() {
            return Err(SHAMapError::InvalidState(
                "SHAMap leaf payload cannot be empty",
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
        if data.is_empty() {
            return Err(SHAMapError::InvalidState(
                "SHAMap leaf payload cannot be empty",
            ));
        }
        self.ensure_mutable()?;
        let _ = update_in_inner(&mut self.root, 0, self.kind, key, data)?;
        Ok(())
    }

    /// Inserts `(key, data)` if absent or updates its payload if already present.
    ///
    /// Returns `Ok(true)` if a new key was inserted, or `Ok(false)` if an existing key
    /// was updated.
    pub fn upsert(&mut self, key: [u8; 32], data: Vec<u8>) -> Result<bool, SHAMapError> {
        if data.is_empty() {
            return Err(SHAMapError::InvalidState(
                "SHAMap leaf payload cannot be empty",
            ));
        }
        self.ensure_mutable()?;
        let outcome = upsert_in_inner(&mut self.root, 0, self.kind, key, data)?;
        Ok(matches!(outcome, UpsertOutcome::Inserted))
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
        if self.root.has_unloaded {
            let mut root = Arc::clone(&self.root);
            let outcome = delete_from_inner(&mut root, 0, key)?;
            if !matches!(outcome, DeleteOutcome::NotFound) {
                self.root = root;
                return Ok(true);
            }
            return Ok(false);
        }
        let outcome = delete_from_inner(&mut self.root, 0, key)?;
        Ok(!matches!(outcome, DeleteOutcome::NotFound))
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
        self.ensure_root_loaded()?;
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

    /// Returns the smallest loaded leaf key strictly greater than `key` (and strictly
    /// less than `limit` if `Some`), traversing the radix-16 trie in `O(depth)`.
    #[must_use]
    pub fn succ(&self, key: &[u8; 32], limit: Option<&[u8; 32]>) -> Option<[u8; 32]> {
        if let Some(lim) = limit {
            if lim <= key {
                return None;
            }
        }
        let candidate = succ_in_inner(&self.root, 0, key)?;
        if let Some(lim) = limit {
            if candidate >= *lim {
                return None;
            }
        }
        Some(candidate)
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
        self.ensure_root_loaded()?;
        if self.root.is_empty() {
            return Ok(());
        }
        let _ = visit_diff_inners(&self.root, None, SHAMapNodeID::root(), &mut visitor)?;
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
        self.ensure_root_loaded()?;
        if let Some(b) = base {
            b.ensure_root_loaded()?;
        }
        if self.root.is_empty() {
            return Ok(());
        }
        let base_root = if let Some(b) = base {
            if self.kind != b.kind {
                return Err(SHAMapError::InvalidState(
                    "cannot diff SHAMaps of different SHAMapKind",
                ));
            }
            if Arc::ptr_eq(&self.root, &b.root) || self.root_hash() == b.root_hash() {
                return Ok(());
            }
            Some(&*b.root)
        } else {
            None
        };
        let _ = visit_diff_inners(&self.root, base_root, SHAMapNodeID::root(), &mut visitor)?;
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
                BranchSlot::Leaf(leaf) => {
                    return Some((&leaf.key, leaf.data.as_slice()));
                }
                BranchSlot::Inner(child) => {
                    self.stack.push((child, 0));
                }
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
        match slot {
            BranchSlot::Leaf(_) => count += 1,
            BranchSlot::Inner(child) => count += count_leaves(child),
            BranchSlot::Empty | BranchSlot::Unloaded(_) => {}
        }
    }
    count
}

fn first_leaf_key(slot: &BranchSlot) -> Option<[u8; 32]> {
    match slot {
        BranchSlot::Empty | BranchSlot::Unloaded(_) => None,
        BranchSlot::Leaf(leaf) => Some(leaf.key),
        BranchSlot::Inner(inner) => inner.branches.iter().find_map(first_leaf_key),
    }
}

fn succ_in_inner(inner: &InnerNode, depth: u8, key: &[u8; 32]) -> Option<[u8; 32]> {
    if depth >= MAX_DEPTH {
        return None;
    }
    let branch = select_branch(depth, key) as usize;
    match &inner.branches[branch] {
        BranchSlot::Leaf(leaf) if leaf.key > *key => return Some(leaf.key),
        BranchSlot::Inner(child) => {
            if let Some(found) = succ_in_inner(child, depth + 1, key) {
                return Some(found);
            }
        }
        BranchSlot::Empty | BranchSlot::Unloaded(_) | BranchSlot::Leaf(_) => {}
    }
    for slot in &inner.branches[(branch + 1)..] {
        if let Some(found) = first_leaf_key(slot) {
            return Some(found);
        }
    }
    None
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
            BranchSlot::Unloaded(hash) => return Err(SHAMapError::MissingNode { hash: **hash }),
            BranchSlot::Leaf(leaf) => {
                if leaf.key == *key {
                    return Ok(Some(leaf));
                }
                return Ok(None);
            }
            BranchSlot::Inner(child) => {
                inner = child;
                depth += 1;
            }
        }
    }
}

fn insert_into_branch_slot(
    slot: &mut BranchSlot,
    depth: u8,
    leaf: Arc<LeafNode>,
) -> Result<(), SHAMapError> {
    match slot {
        BranchSlot::Empty => {
            *slot = BranchSlot::Leaf(leaf);
            Ok(())
        }
        BranchSlot::Unloaded(hash) => Err(SHAMapError::MissingNode { hash: **hash }),
        BranchSlot::Leaf(existing_leaf) => {
            if existing_leaf.key == leaf.key {
                return Err(SHAMapError::DuplicateKey(Hash256(leaf.key)));
            }
            let existing_clone = Arc::clone(existing_leaf);
            let split_subtree = build_split_subtree(depth, existing_clone, leaf)?;
            *slot = BranchSlot::Inner(split_subtree);
            Ok(())
        }
        BranchSlot::Inner(child_inner) => insert_into_inner(child_inner, depth, leaf),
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
            InnerNode::make_mut(inner).branches[branch] = BranchSlot::Leaf(leaf);
            Ok(())
        }
        BranchSlot::Unloaded(hash) => Err(SHAMapError::MissingNode { hash: **hash }),
        BranchSlot::Leaf(existing_leaf) => {
            if existing_leaf.key == leaf.key {
                return Err(SHAMapError::DuplicateKey(Hash256(leaf.key)));
            }
            let existing_clone = Arc::clone(existing_leaf);
            let split_subtree = build_split_subtree(depth + 1, existing_clone, leaf)?;
            InnerNode::make_mut(inner).branches[branch] = BranchSlot::Inner(split_subtree);
            Ok(())
        }
        BranchSlot::Inner(_) => mutate_child_inner(
            inner,
            branch,
            |child_inner| insert_into_inner(child_inner, depth + 1, leaf),
            |()| true,
        ),
    }
}

fn build_split_subtree(
    depth: u8,
    a: Arc<LeafNode>,
    b: Arc<LeafNode>,
) -> Result<Arc<InnerNode>, SHAMapError> {
    if depth >= MAX_DEPTH {
        return Err(SHAMapError::DepthExceeded);
    }
    let ba = select_branch(depth, &a.key) as usize;
    let bb = select_branch(depth, &b.key) as usize;
    let mut node = InnerNode::new();
    if ba == bb {
        let child = build_split_subtree(depth + 1, a, b)?;
        node.branches[ba] = BranchSlot::Inner(child);
    } else {
        node.branches[ba] = BranchSlot::Leaf(a);
        node.branches[bb] = BranchSlot::Leaf(b);
    }
    Ok(Arc::new(node))
}

/// Helper that recurses into `inner.branches[branch]` (which must be `BranchSlot::Inner`)
/// without cloning or invalidating `inner.cached_hash` unless `changed(&res)` is `true`.
fn mutate_child_inner<T>(
    inner: &mut Arc<InnerNode>,
    branch: usize,
    f: impl FnOnce(&mut Arc<InnerNode>) -> Result<T, SHAMapError>,
    changed: impl FnOnce(&T) -> bool,
) -> Result<T, SHAMapError> {
    if let Some(inner_mut) = Arc::get_mut(inner) {
        let BranchSlot::Inner(child_inner) = &mut inner_mut.branches[branch] else {
            unreachable!("checked Inner");
        };
        let res = f(child_inner)?;
        if changed(&res) {
            let _ = inner_mut.cached_hash.take();
        }
        return Ok(res);
    }
    let BranchSlot::Inner(child) = &inner.branches[branch] else {
        unreachable!("checked Inner");
    };
    let mut child_clone = Arc::clone(child);
    let res = f(&mut child_clone)?;
    if changed(&res) {
        InnerNode::make_mut(inner).branches[branch] = BranchSlot::Inner(child_clone);
    }
    Ok(res)
}

fn update_in_inner(
    inner: &mut Arc<InnerNode>,
    depth: u8,
    kind: SHAMapKind,
    key: [u8; 32],
    data: Vec<u8>,
) -> Result<bool, SHAMapError> {
    if depth >= MAX_DEPTH {
        return Err(SHAMapError::DepthExceeded);
    }
    let branch = select_branch(depth, &key) as usize;
    match &inner.branches[branch] {
        BranchSlot::Empty => Err(SHAMapError::KeyNotFound(Hash256(key))),
        BranchSlot::Unloaded(hash) => Err(SHAMapError::MissingNode { hash: **hash }),
        BranchSlot::Leaf(existing) => {
            if existing.key != key {
                return Err(SHAMapError::KeyNotFound(Hash256(key)));
            }
            if existing.data == data {
                return Ok(false);
            }
            let leaf = Arc::new(LeafNode::new(kind, key, data));
            InnerNode::make_mut(inner).branches[branch] = BranchSlot::Leaf(leaf);
            Ok(true)
        }
        BranchSlot::Inner(_) => mutate_child_inner(
            inner,
            branch,
            |child| update_in_inner(child, depth + 1, kind, key, data),
            |&modified| modified,
        ),
    }
}

enum UpsertOutcome {
    Inserted,
    Updated,
    Unchanged,
}

fn upsert_in_inner(
    inner: &mut Arc<InnerNode>,
    depth: u8,
    kind: SHAMapKind,
    key: [u8; 32],
    data: Vec<u8>,
) -> Result<UpsertOutcome, SHAMapError> {
    if depth >= MAX_DEPTH {
        return Err(SHAMapError::DepthExceeded);
    }
    let branch = select_branch(depth, &key) as usize;
    match &inner.branches[branch] {
        BranchSlot::Empty => {
            let leaf = Arc::new(LeafNode::new(kind, key, data));
            InnerNode::make_mut(inner).branches[branch] = BranchSlot::Leaf(leaf);
            Ok(UpsertOutcome::Inserted)
        }
        BranchSlot::Unloaded(hash) => Err(SHAMapError::MissingNode { hash: **hash }),
        BranchSlot::Leaf(existing) => {
            if existing.key == key {
                if existing.data == data {
                    return Ok(UpsertOutcome::Unchanged);
                }
                let leaf = Arc::new(LeafNode::new(kind, key, data));
                InnerNode::make_mut(inner).branches[branch] = BranchSlot::Leaf(leaf);
                return Ok(UpsertOutcome::Updated);
            }
            let existing_clone = Arc::clone(existing);
            let leaf = Arc::new(LeafNode::new(kind, key, data));
            let split_subtree = build_split_subtree(depth + 1, existing_clone, leaf)?;
            InnerNode::make_mut(inner).branches[branch] = BranchSlot::Inner(split_subtree);
            Ok(UpsertOutcome::Inserted)
        }
        BranchSlot::Inner(_) => mutate_child_inner(
            inner,
            branch,
            |child| upsert_in_inner(child, depth + 1, kind, key, data),
            |outcome| !matches!(outcome, UpsertOutcome::Unchanged),
        ),
    }
}

enum DeleteOutcome {
    NotFound,
    Empty,
    SingleLeaf(Arc<LeafNode>),
    Keep,
}

fn only_below_slot(slot: &BranchSlot) -> Result<Option<Arc<LeafNode>>, SHAMapError> {
    match slot {
        BranchSlot::Leaf(leaf) => Ok(Some(Arc::clone(leaf))),
        BranchSlot::Inner(inner) => {
            let mut sole_branch: Option<&BranchSlot> = None;
            for child in &inner.branches {
                if !child.is_empty() {
                    if sole_branch.is_some() {
                        return Ok(None);
                    }
                    sole_branch = Some(child);
                }
            }
            match sole_branch {
                Some(child) => only_below_slot(child),
                None => Ok(None),
            }
        }
        BranchSlot::Empty => Ok(None),
        BranchSlot::Unloaded(hash) => Err(SHAMapError::MissingNode { hash: **hash }),
    }
}

fn delete_from_inner(
    inner: &mut Arc<InnerNode>,
    depth: u8,
    key: &[u8; 32],
) -> Result<DeleteOutcome, SHAMapError> {
    if depth >= MAX_DEPTH {
        return Err(SHAMapError::DepthExceeded);
    }
    let branch = select_branch(depth, key) as usize;
    match &inner.branches[branch] {
        BranchSlot::Empty => return Ok(DeleteOutcome::NotFound),
        BranchSlot::Unloaded(hash) => return Err(SHAMapError::MissingNode { hash: **hash }),
        BranchSlot::Leaf(existing) => {
            if existing.key != *key {
                return Ok(DeleteOutcome::NotFound);
            }
            InnerNode::make_mut(inner).branches[branch] = BranchSlot::Empty;
        }
        BranchSlot::Inner(_) => {
            let child_outcome = mutate_child_inner(
                inner,
                branch,
                |child| delete_from_inner(child, depth + 1, key),
                |outcome| !matches!(outcome, DeleteOutcome::NotFound),
            )?;
            match child_outcome {
                DeleteOutcome::NotFound => return Ok(DeleteOutcome::NotFound),
                DeleteOutcome::Empty => {
                    InnerNode::make_mut(inner).branches[branch] = BranchSlot::Empty;
                }
                DeleteOutcome::SingleLeaf(leaf) => {
                    InnerNode::make_mut(inner).branches[branch] = BranchSlot::Leaf(leaf);
                }
                DeleteOutcome::Keep => {}
            }
        }
    }

    if depth == 0 {
        return Ok(DeleteOutcome::Keep);
    }

    let mut non_empty_idx: Option<usize> = None;
    let mut non_empty_count = 0usize;
    for (idx, slot) in inner.branches.iter().enumerate() {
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
        Some(idx) => {
            if let Some(leaf) = only_below_slot(&inner.branches[idx])? {
                Ok(DeleteOutcome::SingleLeaf(leaf))
            } else {
                Ok(DeleteOutcome::Keep)
            }
        }
    }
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
                if base_slot.is_some_and(|bs| bs.hash() == **hash) {
                    continue;
                }
                return Err(SHAMapError::MissingNode { hash: **hash });
            }
            BranchSlot::Leaf(leaf) => {
                if let Some(bs) = base_slot {
                    match bs {
                        BranchSlot::Leaf(bl) if Arc::ptr_eq(leaf, bl) || leaf.hash == bl.hash => {
                            continue;
                        }
                        BranchSlot::Unloaded(bh) if leaf.hash == **bh => continue,
                        _ => {}
                    }
                }
                let child_id = id.child(branch as u8)?;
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
            BranchSlot::Inner(child_inner) => {
                if let Some(bs) = base_slot {
                    match bs {
                        BranchSlot::Inner(bi)
                            if Arc::ptr_eq(child_inner, bi) || child_inner.hash() == bi.hash() =>
                        {
                            continue;
                        }
                        BranchSlot::Unloaded(bh) if child_inner.hash() == **bh => continue,
                        _ => {}
                    }
                }
                let child_id = id.child(branch as u8)?;
                let next_base = match base_slot {
                    Some(BranchSlot::Inner(bi)) => Some(&**bi),
                    _ => None,
                };
                if !visit_diff_inners(child_inner, next_base, child_id, visitor)? {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn brute_succ(map: &SHAMap, key: &[u8; 32], limit: Option<&[u8; 32]>) -> Option<[u8; 32]> {
        map.iter()
            .map(|(k, _)| *k)
            .find(|k| k > key && limit.is_none_or(|lim| k < lim))
    }

    #[test]
    fn inner_node_size_is_compact() {
        // Without TreeNode double-Arc and with Box<[u8; 32]> for Unloaded,
        // InnerNode is ~296B (down from ~680B).
        assert!(
            std::mem::size_of::<InnerNode>() <= 320,
            "InnerNode unexpectedly large: {} bytes",
            std::mem::size_of::<InnerNode>()
        );
    }

    #[test]
    fn succ_matches_iter_across_edge_cases() {
        let mut map = SHAMap::new(SHAMapKind::State);
        assert_eq!(map.succ(&[0u8; 32], None), None);

        // Single leaf
        let single = [0x50u8; 32];
        map.insert(single, vec![1; 16]).unwrap();
        assert_eq!(map.succ(&[0u8; 32], None), Some(single));
        assert_eq!(map.succ(&single, None), None);
        assert_eq!(map.succ(&[0xFFu8; 32], None), None);
        assert_eq!(map.succ(&[0u8; 32], Some(&single)), None);

        // Add keys with deep shared prefixes, adjacent keys, and boundary keys.
        let mut keys = vec![[0x00u8; 32], [0xFFu8; 32], single, [0x12u8; 32]];
        // Deep shared prefix (first 20 bytes identical)
        for last in [0x00u8, 0x01, 0x0F, 0x10, 0x7F, 0x80, 0xFE, 0xFF] {
            let mut k = [0xABu8; 32];
            k[20] = last;
            keys.push(k);
        }
        // Deterministic pseudo-random spread across all 16 root branches
        let mut state: u64 = 0x1234_5678_9ABC_DEF0;
        for i in 0..80u8 {
            let mut k = [0u8; 32];
            for chunk in k.as_chunks_mut::<8>().0 {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *chunk = state.to_be_bytes();
            }
            k[0] = (i % 16) << 4 | (k[0] & 0x0F);
            keys.push(k);
        }

        for k in &keys {
            let _ = map.upsert(*k, vec![0xCC; 16]).unwrap();
        }

        // Build probes: every inserted key, key-1, key+1, plus random probes.
        let mut probes = vec![[0u8; 32], [0xFFu8; 32]];
        for k in &keys {
            probes.push(*k);
            let mut plus = *k;
            for b in plus.iter_mut().rev() {
                if *b < 0xFF {
                    *b += 1;
                    break;
                }
                *b = 0;
            }
            probes.push(plus);
            let mut minus = *k;
            for b in minus.iter_mut().rev() {
                if *b > 0 {
                    *b -= 1;
                    break;
                }
                *b = 0xFF;
            }
            probes.push(minus);
        }

        for probe in &probes {
            let expected = brute_succ(&map, probe, None);
            assert_eq!(map.succ(probe, None), expected, "mismatch without limit");
            if let Some(exp) = expected {
                // Limit == expected -> excluded (strictly less than limit)
                assert_eq!(map.succ(probe, Some(&exp)), None);
                // Limit == probe -> excluded
                assert_eq!(map.succ(probe, Some(probe)), None);
                // Limit > expected -> included
                let mut lim_above = exp;
                for b in lim_above.iter_mut().rev() {
                    if *b < 0xFF {
                        *b += 1;
                        break;
                    }
                    *b = 0;
                }
                if lim_above > exp {
                    assert_eq!(map.succ(probe, Some(&lim_above)), Some(exp));
                }
            }
        }
    }

    #[test]
    fn noop_mutations_preserve_cow_sharing() {
        let mut map = SHAMap::new(SHAMapKind::State);
        let k1 = [0x11u8; 32];
        let k2 = [0x12u8; 32];
        let missing = [0x13u8; 32];
        map.insert(k1, vec![1; 16]).unwrap();
        map.insert(k2, vec![2; 16]).unwrap();
        let _ = map.root_hash();

        let mut fork = map.snapshot();
        assert!(Arc::ptr_eq(&map.root, &fork.root));

        // Unchanged update, unchanged upsert, and missing delete must not CoW-clone root.
        fork.update(k1, vec![1; 16]).unwrap();
        assert!(Arc::ptr_eq(&map.root, &fork.root));
        assert!(!fork.upsert(k2, vec![2; 16]).unwrap());
        assert!(Arc::ptr_eq(&map.root, &fork.root));
        assert!(!fork.try_delete(&missing).unwrap());
        assert!(Arc::ptr_eq(&map.root, &fork.root));
        assert!(matches!(
            fork.update(missing, vec![3; 16]),
            Err(SHAMapError::KeyNotFound(_))
        ));
        assert!(Arc::ptr_eq(&map.root, &fork.root));
    }

    #[test]
    fn insert_batch_parallel_matches_serial_and_is_atomic_on_duplicate() {
        let entries: Vec<([u8; 32], Vec<u8>)> = (0..256u32)
            .map(|i| {
                let k = xrpl_crypto::sha512_half(&i.to_be_bytes());
                let v = vec![(i & 0xFF) as u8; 48];
                (k, v)
            })
            .collect();

        let mut serial = SHAMap::new(SHAMapKind::TransactionWithMeta);
        for (k, v) in &entries {
            serial.insert(*k, v.clone()).unwrap();
        }

        let mut parallel = SHAMap::new(SHAMapKind::TransactionWithMeta);
        parallel.insert_batch_parallel(entries.clone()).unwrap();
        assert_eq!(parallel.root_hash(), serial.root_hash());
        assert_eq!(parallel.len(), serial.len());

        // Atomic rollback on duplicate key: root hash and len must remain unchanged.
        let before_hash = parallel.root_hash();
        let before_len = parallel.len();
        let mut with_dup: Vec<([u8; 32], Vec<u8>)> = (1000..1030u32)
            .map(|i| (xrpl_crypto::sha512_half(&i.to_be_bytes()), vec![7u8; 24]))
            .collect();
        with_dup.push(entries[42].clone());
        assert!(matches!(
            parallel.insert_batch_parallel(with_dup),
            Err(SHAMapError::DuplicateKey(_))
        ));
        assert_eq!(parallel.root_hash(), before_hash);
        assert_eq!(parallel.len(), before_len);
    }

    #[test]
    fn try_delete_with_unloaded_sole_sibling_returns_missing_node_atomically() {
        let mut k1 = [0u8; 32];
        k1[0] = 0x10;
        let mut k2 = [0u8; 32];
        k2[0] = 0x11;

        let leaf1 = Arc::new(LeafNode::new(SHAMapKind::State, k1, vec![0xAA; 16]));
        let leaf2 = Arc::new(LeafNode::new(SHAMapKind::State, k2, vec![0xBB; 16]));
        let leaf2_hash = leaf2.hash;

        // Build a pruned Immutable map where depth-1 branch 0 is Leaf(k1) and branch 1 is Unloaded(leaf2).
        let mut child = InnerNode::new();
        child.branches[0] = BranchSlot::Leaf(leaf1);
        child.branches[1] = BranchSlot::Unloaded(Box::new(leaf2_hash));
        child.refresh_has_unloaded();
        assert!(child.has_unloaded);

        let mut root = InnerNode::new();
        root.branches[1] = BranchSlot::Inner(Arc::new(child));
        root.refresh_has_unloaded();
        assert!(root.has_unloaded);

        let pruned = SHAMap {
            kind: SHAMapKind::State,
            state: SHAMapState::Immutable,
            root: Arc::new(root),
            expected_root_hash: None,
            root_loaded: true,
        };
        let mut fork = pruned.snapshot();
        let before_hash = fork.root_hash();

        let err = fork.try_delete(&k1).unwrap_err();
        assert!(matches!(err, SHAMapError::MissingNode { hash } if hash == leaf2_hash));
        assert_eq!(fork.root_hash(), before_hash);
        assert!(fork.contains_key(&k1));
    }

    #[test]
    fn hydrated_syncing_map_deleting_final_leaf_stays_complete() {
        let mut src = SHAMap::new(SHAMapKind::State);
        let key = [0x42u8; 32];
        src.insert(key, vec![1, 2, 3, 4]).unwrap();
        let root_hash = src.root_hash();

        let mut synced = SHAMap::new_syncing(SHAMapKind::State, root_hash);
        assert!(!synced.is_complete());
        let fat = src.get_node_fat(&SHAMapNodeID::root(), 2, true).unwrap();
        for (id, wire) in fat {
            synced.add_known_node_wire(&id, &wire).unwrap();
        }
        assert!(synced.is_complete());
        assert_eq!(synced.try_get(&key).unwrap(), Some(&[1, 2, 3, 4][..]));

        assert!(synced.try_delete(&key).unwrap());
        assert!(synced.is_empty());
        assert!(synced.is_complete());
        assert_eq!(synced.try_get(&key).unwrap(), None);
    }

    #[test]
    fn unhydrated_syncing_map_set_immutable_snapshot_stays_incomplete_and_rejects_mutation() {
        let expected = [0x77u8; 32];
        let mut syncing = SHAMap::new_syncing(SHAMapKind::State, expected);
        assert!(!syncing.is_complete());

        syncing.set_immutable();
        let mut snap = syncing.snapshot();
        assert!(!snap.is_complete());
        assert_eq!(
            snap.missing_nodes(1),
            vec![(SHAMapNodeID::root(), expected)]
        );
        assert!(matches!(
            snap.insert([0x11u8; 32], vec![1]),
            Err(SHAMapError::InvalidState(_))
        ));
        assert!(matches!(
            snap.put([0x11u8; 32], vec![1]),
            Err(SHAMapError::InvalidState(_))
        ));
        assert!(matches!(
            snap.try_delete(&[0x11u8; 32]),
            Err(SHAMapError::InvalidState(_))
        ));
        assert!(matches!(
            snap.slot_at(0, &[0u8; 32]),
            Err(SHAMapError::MissingNode { hash }) if hash == expected
        ));
        assert!(matches!(
            snap.visit_subtree_leaves(0, &[0u8; 32], &mut |_, _| {}),
            Err(SHAMapError::MissingNode { hash }) if hash == expected
        ));
    }

    #[test]
    fn empty_leaf_payload_rejected_across_all_shamap_mutators() {
        for kind in [
            SHAMapKind::State,
            SHAMapKind::TransactionNoMeta,
            SHAMapKind::TransactionWithMeta,
        ] {
            let mut map = SHAMap::new(kind);
            let existing_key = [0x11u8; 32];
            map.insert(existing_key, vec![0xAA; 16]).unwrap();
            let root_before = map.root_hash();
            let len_before = map.len();

            let phantom_key = [0x22u8; 32];
            assert!(matches!(
                map.insert(phantom_key, Vec::new()),
                Err(SHAMapError::InvalidState(_))
            ));
            assert!(matches!(
                map.update(existing_key, Vec::new()),
                Err(SHAMapError::InvalidState(_))
            ));
            assert!(matches!(
                map.upsert(phantom_key, Vec::new()),
                Err(SHAMapError::InvalidState(_))
            ));
            assert!(matches!(
                map.upsert(existing_key, Vec::new()),
                Err(SHAMapError::InvalidState(_))
            ));

            // Small batch (< 16) containing an empty payload must fail atomically.
            let small_batch = vec![([0x33u8; 32], vec![1, 2, 3]), (phantom_key, Vec::new())];
            assert!(matches!(
                map.insert_batch_parallel(small_batch),
                Err(SHAMapError::InvalidState(_))
            ));

            // Large parallel batch (>= 16) containing an empty payload must fail atomically.
            let mut large_batch: Vec<([u8; 32], Vec<u8>)> = (0u8..20)
                .map(|i| {
                    let mut k = [0x40u8; 32];
                    k[0] = i;
                    (k, vec![i.wrapping_add(1); 8])
                })
                .collect();
            large_batch.push((phantom_key, Vec::new()));
            assert!(matches!(
                map.insert_batch_parallel(large_batch),
                Err(SHAMapError::InvalidState(_))
            ));

            if kind == SHAMapKind::TransactionNoMeta {
                assert!(matches!(
                    map.insert_tx(Vec::new()),
                    Err(SHAMapError::InvalidState(_))
                ));
            }

            assert_eq!(map.root_hash(), root_before);
            assert_eq!(map.len(), len_before);
            assert_eq!(map.get(&existing_key), Some(&[0xAA; 16][..]));
            assert_eq!(map.get(&phantom_key), None);
        }
    }
}
