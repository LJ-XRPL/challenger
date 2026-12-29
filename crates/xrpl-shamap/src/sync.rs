//! Partial tree synchronization and `get_node_fat` wire helpers for `xrpl-nodestore`
//! and `xrpl-overlay`.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, OnceLock};

use crate::error::SHAMapError;
use crate::map::{SHAMap, SHAMapState};
use crate::node::{BranchSlot, DecodedNode, InnerNode, LeafNode, SHAMapKind};
use crate::node_id::{select_branch, SHAMapNodeID, BRANCH_FACTOR, MAX_DEPTH};

pub mod shard;

#[cfg(test)]
mod graft_tests;
#[cfg(test)]
mod shard_tests;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CacheKey {
    Inner(SHAMapNodeID, [u8; 32]),
    Leaf([u8; 32]),
}

/// Default maximum byte budget for [`SHAMapNodeCache`] (64 MiB).
pub const DEFAULT_NODE_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Bounded `O(1)` content-addressed cache of complete `SHAMap` subtrees (`Inner` and `Leaf`
/// `Arc`s) keyed by `(SHAMapNodeID, hash)` for inner nodes and node hash for leaves. Used to
/// graft matching subtrees into a syncing candidate `TxSet` `SHAMap` in `O(unloaded_slots)`
/// instead of scanning donor trees.
#[derive(Debug)]
pub struct SHAMapNodeCache {
    kind: SHAMapKind,
    max_entries: usize,
    max_bytes: usize,
    total_bytes: usize,
    nodes: HashMap<CacheKey, (BranchSlot, usize)>,
    order: VecDeque<CacheKey>,
}

impl SHAMapNodeCache {
    /// Creates an empty cache for maps of `kind`, holding at most `max_entries` node entries
    /// and [`DEFAULT_NODE_CACHE_MAX_BYTES`] bytes.
    #[must_use]
    pub fn new(kind: SHAMapKind, max_entries: usize) -> Self {
        Self::with_max_bytes(kind, max_entries, DEFAULT_NODE_CACHE_MAX_BYTES)
    }

    /// Creates an empty cache for maps of `kind`, holding at most `max_entries` node entries
    /// and `max_bytes` total payload bytes.
    #[must_use]
    pub fn with_max_bytes(kind: SHAMapKind, max_entries: usize, max_bytes: usize) -> Self {
        Self {
            kind,
            max_entries: max_entries.max(1),
            max_bytes,
            total_bytes: 0,
            nodes: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Updates the maximum number of cached entries, evicting oldest entries immediately if
    /// the current count exceeds the new limit.
    pub fn set_max_entries(&mut self, max_entries: usize) {
        self.max_entries = max_entries.max(1);
        while self.nodes.len() > self.max_entries {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some((_, removed_bytes)) = self.nodes.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
            }
        }
    }

    /// Number of distinct node entries currently indexed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` when no nodes are indexed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Total bytes currently accounted for across all cached nodes.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Maximum byte budget configured for this cache.
    #[must_use]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Indexes every complete non-empty inner and leaf node of `map` into the cache.
    pub fn index_map(&mut self, map: &SHAMap) {
        if map.kind != self.kind || map.is_syncing() || map.root.is_empty() {
            return;
        }
        let _ = self.index_inner(SHAMapNodeID::root(), &map.root);
    }

    /// Indexes a single leaf directly into the cache (e.g. from P2P/RPC mempool admission)
    /// so `graft_from_cache` can satisfy `LiTsCandidate` leaves locally without extra WAN RTTs.
    /// Returns `false` and ignores the entry if `data.len() > max_bytes` or if
    /// `self.kind == SHAMapKind::TransactionNoMeta` and the computed leaf hash does not match
    /// `key`.
    pub fn insert_leaf(&mut self, key: [u8; 32], data: Vec<u8>) -> bool {
        if data.is_empty() {
            return false;
        }
        let entry_bytes = data.len();
        if entry_bytes > self.max_bytes {
            return false;
        }
        let leaf = Arc::new(LeafNode::new(self.kind, key, data));
        if self.kind == SHAMapKind::TransactionNoMeta && leaf.hash != key {
            return false;
        }
        self.insert_slot(
            CacheKey::Leaf(leaf.hash),
            BranchSlot::Leaf(leaf),
            entry_bytes,
        )
    }

    fn insert_slot(&mut self, key: CacheKey, slot: BranchSlot, entry_bytes: usize) -> bool {
        if entry_bytes > self.max_bytes {
            return false;
        }
        if self.nodes.contains_key(&key) {
            return true;
        }
        while self.nodes.len() >= self.max_entries
            || self.total_bytes.saturating_add(entry_bytes) > self.max_bytes
        {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some((_, removed_bytes)) = self.nodes.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
            }
        }
        if self.nodes.len() >= self.max_entries
            || self.total_bytes.saturating_add(entry_bytes) > self.max_bytes
        {
            return false;
        }
        self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
        self.nodes.insert(key, (slot, entry_bytes));
        self.order.push_back(key);
        true
    }

    fn index_inner(&mut self, id: SHAMapNodeID, inner: &InnerNode) -> usize {
        let mut subtree_bytes = std::mem::size_of::<InnerNode>();
        for (branch, slot) in inner.branches.iter().enumerate() {
            match slot {
                BranchSlot::Inner(child) if !child.has_unloaded => {
                    let Ok(child_id) = id.child(branch as u8) else {
                        continue;
                    };
                    let child_bytes = self.index_inner(child_id, child);
                    subtree_bytes = subtree_bytes.saturating_add(child_bytes);
                    self.insert_slot(
                        CacheKey::Inner(child_id, child.hash()),
                        BranchSlot::Inner(Arc::clone(child)),
                        child_bytes,
                    );
                }
                BranchSlot::Leaf(leaf) => {
                    let leaf_bytes = leaf.data.len();
                    subtree_bytes = subtree_bytes.saturating_add(leaf_bytes);
                    self.insert_slot(
                        CacheKey::Leaf(leaf.hash),
                        BranchSlot::Leaf(Arc::clone(leaf)),
                        leaf_bytes,
                    );
                }
                _ => {}
            }
        }
        subtree_bytes
    }
}

impl SHAMap {
    /// Returns `true` when this map has no missing/unloaded nodes (including an empty
    /// map initialized with `root_hash == [0u8; 32]`).
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.unfetched_root_hash().is_none() && !self.root.has_unloaded
    }

    /// Returns up to `max` missing `(SHAMapNodeID, expected_hash)` pairs needed to
    /// complete this map (in breadth-first order).
    #[must_use]
    pub fn missing_nodes(&self, max: usize) -> Vec<(SHAMapNodeID, [u8; 32])> {
        if max == 0 {
            return Vec::new();
        }
        if let Some(expected) = self.unfetched_root_hash() {
            return vec![(SHAMapNodeID::root(), expected)];
        }
        if !self.root.has_unloaded {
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
                    BranchSlot::Empty | BranchSlot::Leaf(_) => {}
                    BranchSlot::Unloaded(hash) => {
                        missing.push((child_id, **hash));
                        if missing.len() >= max {
                            return missing;
                        }
                    }
                    BranchSlot::Inner(child_inner) => {
                        if child_inner.has_unloaded {
                            queue.push_back((child_id, child_inner));
                        }
                    }
                }
            }
        }

        missing
    }

    /// Hydrates a complete immutable [`SHAMap`] directly from a synchronous node loader
    /// `fetch`, optionally CoW-sharing any unchanged subtrees from `base` whose hash matches.
    ///
    /// Builds the tree in a single `O(N)` pass with 16-way parallel branch hydration via `rayon`,
    /// avoiding repeated `missing_nodes` walks and `Arc::make_mut` path copying.
    pub fn load_with_base<E, F>(
        kind: SHAMapKind,
        root_hash: [u8; 32],
        base: Option<&SHAMap>,
        fetch: F,
    ) -> Result<Self, E>
    where
        E: From<SHAMapError> + Send,
        F: Fn(&[u8; 32]) -> Result<DecodedNode, E> + Sync,
    {
        if root_hash == [0u8; 32] {
            return Ok(Self {
                kind,
                root: Arc::new(InnerNode::new()),
                state: SHAMapState::Immutable,
                expected_root_hash: None,
                root_loaded: true,
            });
        }

        let valid_base = base.filter(|b| b.kind == kind && b.is_complete());
        if let Some(b) = valid_base {
            if b.root.hash() == root_hash {
                return Ok(Self {
                    kind,
                    root: Arc::clone(&b.root),
                    state: SHAMapState::Immutable,
                    expected_root_hash: None,
                    root_loaded: true,
                });
            }
        }

        let root_decoded = fetch(&root_hash)?;
        let DecodedNode::Inner { child_hashes, hash } = root_decoded else {
            return Err(SHAMapError::InvalidWireNode(
                "SHAMap root must be an inner node".to_owned(),
            )
            .into());
        };
        if hash != root_hash {
            return Err(SHAMapError::HashMismatch {
                expected: root_hash,
                actual: hash,
            }
            .into());
        }

        let base_root = valid_base.map(|b| b.root.as_ref());

        use rayon::prelude::*;
        let branch_results: Vec<Result<BranchSlot, E>> = (0..BRANCH_FACTOR)
            .into_par_iter()
            .map(|branch| {
                let expected = child_hashes[branch];
                if expected == [0u8; 32] {
                    return Ok(BranchSlot::Empty);
                }
                let child_id = SHAMapNodeID::root().child(branch as u8).map_err(E::from)?;
                let base_slot = base_root.map(|br| &br.branches[branch]);
                load_branch_slot(kind, expected, child_id, base_slot, &fetch)
            })
            .collect();

        let mut branches: [BranchSlot; BRANCH_FACTOR] = std::array::from_fn(|_| BranchSlot::Empty);
        for (idx, res) in branch_results.into_iter().enumerate() {
            branches[idx] = res?;
        }

        let cached_hash = OnceLock::new();
        let _ = cached_hash.set(root_hash);
        let root = Arc::new(InnerNode {
            branches,
            cached_hash,
            has_unloaded: false,
        });

        Ok(Self {
            kind,
            root,
            state: SHAMapState::Immutable,
            expected_root_hash: None,
            root_loaded: true,
        })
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
        if !self.is_syncing() || self.root_loaded {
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
        self.root_loaded = true;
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
            if !self.root_loaded && self.expected_root_hash.is_some() {
                return self.apply_root_node(decoded);
            }
            let expected = self.root_hash();
            let actual = decoded.hash();
            if actual != expected {
                return Err(SHAMapError::HashMismatch { expected, actual });
            }
            return Ok(());
        }

        if self.is_syncing() && !self.root_loaded {
            return Err(SHAMapError::InvalidState(
                "root node must be added before child nodes",
            ));
        }

        let target_depth = id.depth();
        insert_synced_node(&mut self.root, 0, id, target_depth, self.kind, decoded)?;
        self.maybe_finish_sync();
        Ok(())
    }

    /// Grafts complete matching subtrees (inner or leaf nodes whose hash matches an
    /// `Unloaded` slot at the exact same position) from `donor` into this syncing map.
    /// Returns the number of slots filled locally without network I/O.
    pub fn graft_missing_from(&mut self, donor: &SHAMap) -> usize {
        if self.is_immutable()
            || !self.is_syncing()
            || !self.root_loaded
            || self.kind != donor.kind
            || donor.is_syncing()
            || !donor.root_loaded
            || donor.root.is_empty()
        {
            return 0;
        }
        fn graft_inner(dst: &mut InnerNode, src: &InnerNode) -> usize {
            if !dst.has_unloaded {
                return 0;
            }
            let mut grafted = 0usize;
            for i in 0..16 {
                match (&mut dst.branches[i], &src.branches[i]) {
                    (BranchSlot::Unloaded(h), BranchSlot::Inner(s))
                        if !s.has_unloaded && s.hash() == **h =>
                    {
                        dst.branches[i] = BranchSlot::Inner(Arc::clone(s));
                        grafted += 1;
                    }
                    (BranchSlot::Unloaded(h), BranchSlot::Leaf(s)) if s.hash == **h => {
                        dst.branches[i] = BranchSlot::Leaf(Arc::clone(s));
                        grafted += 1;
                    }
                    (BranchSlot::Inner(d), BranchSlot::Inner(s)) if d.has_unloaded => {
                        let d_mut = Arc::make_mut(d);
                        grafted += graft_inner(d_mut, s);
                    }
                    _ => {}
                }
            }
            if grafted > 0 {
                dst.refresh_has_unloaded();
            }
            grafted
        }
        let grafted = graft_inner(Arc::make_mut(&mut self.root), &donor.root);
        if grafted > 0 {
            self.maybe_finish_sync();
        }
        grafted
    }

    /// Grafts complete matching subtrees from a bounded `O(1)` content-addressed
    /// [`SHAMapNodeCache`] into this syncing map.
    /// Returns the number of unloaded slots filled locally without network I/O.
    pub fn graft_from_cache(&mut self, cache: &SHAMapNodeCache) -> usize {
        if self.is_immutable()
            || !self.is_syncing()
            || !self.root_loaded
            || self.kind != cache.kind
            || cache.nodes.is_empty()
        {
            return 0;
        }
        fn graft_inner(
            id: SHAMapNodeID,
            dst: &mut InnerNode,
            nodes: &HashMap<CacheKey, (BranchSlot, usize)>,
        ) -> usize {
            if !dst.has_unloaded {
                return 0;
            }
            let mut grafted = 0usize;
            for (i, slot) in dst.branches.iter_mut().enumerate() {
                let Ok(child_id) = id.child(i as u8) else {
                    continue;
                };
                match slot {
                    BranchSlot::Unloaded(h) => {
                        let h = **h;
                        if let Some((BranchSlot::Inner(s), _)) =
                            nodes.get(&CacheKey::Inner(child_id, h))
                        {
                            *slot = BranchSlot::Inner(Arc::clone(s));
                            grafted += 1;
                        } else if let Some((BranchSlot::Leaf(s), _)) = nodes.get(&CacheKey::Leaf(h))
                        {
                            if child_id.is_prefix_of(&s.key) {
                                *slot = BranchSlot::Leaf(Arc::clone(s));
                                grafted += 1;
                            }
                        }
                    }
                    BranchSlot::Inner(d) if d.has_unloaded => {
                        let d_mut = Arc::make_mut(d);
                        grafted += graft_inner(child_id, d_mut, nodes);
                    }
                    _ => {}
                }
            }
            if grafted > 0 {
                dst.refresh_has_unloaded();
            }
            grafted
        }
        let grafted = graft_inner(
            SHAMapNodeID::root(),
            Arc::make_mut(&mut self.root),
            &cache.nodes,
        );
        if grafted > 0 {
            self.maybe_finish_sync();
        }
        grafted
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
        self.get_node_fat_bounded(wanted, depth, fat_leaves, usize::MAX, usize::MAX)
    }

    /// Serializes the node at `wanted` and optionally its subtree descendants up to
    /// `depth` levels as `(SHAMapNodeID, wire_bytes)` pairs, stopping immediately once
    /// `max_nodes` or `max_bytes` would be exceeded.
    pub fn get_node_fat_bounded(
        &self,
        wanted: &SHAMapNodeID,
        depth: u32,
        fat_leaves: bool,
        max_nodes: usize,
        max_bytes: usize,
    ) -> Result<Vec<(SHAMapNodeID, Vec<u8>)>, SHAMapError> {
        self.ensure_root_loaded()?;
        if self.root.is_empty() || max_nodes == 0 || max_bytes == 0 {
            return Ok(Vec::new());
        }
        let mut cur_id = SHAMapNodeID::root();
        let mut cur_inner: &InnerNode = &self.root;
        let mut budget = FatBudget::new(max_nodes, max_bytes);

        if wanted.is_root() {
            let mut out = Vec::new();
            collect_fat_inner(cur_id, cur_inner, depth, fat_leaves, &mut budget, &mut out)?;
            return Ok(out);
        }

        for d in 0..wanted.depth() {
            let branch = select_branch(d, wanted.node_id());
            cur_id = cur_id.child(branch)?;
            match &cur_inner.branches[branch as usize] {
                BranchSlot::Empty => return Ok(Vec::new()),
                BranchSlot::Unloaded(hash) => {
                    return Err(SHAMapError::MissingNode { hash: **hash });
                }
                BranchSlot::Leaf(leaf) => {
                    if d + 1 == wanted.depth() && cur_id.is_prefix_of(&leaf.key) {
                        if leaf.data.len() > max_bytes {
                            return Ok(Vec::new());
                        }
                        let mut out = Vec::new();
                        budget.try_push(&mut out, cur_id, leaf.serialize_for_wire());
                        return Ok(out);
                    }
                    return Ok(Vec::new());
                }
                BranchSlot::Inner(child_inner) => {
                    if d + 1 == wanted.depth() {
                        let mut out = Vec::new();
                        collect_fat_inner(
                            cur_id,
                            child_inner,
                            depth,
                            fat_leaves,
                            &mut budget,
                            &mut out,
                        )?;
                        return Ok(out);
                    }
                    cur_inner = child_inner;
                }
            }
        }

        Ok(Vec::new())
    }
}

pub(crate) fn insert_synced_node(
    inner: &mut Arc<InnerNode>,
    depth: u8,
    id: &SHAMapNodeID,
    target_depth: u8,
    expected_kind: SHAMapKind,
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
            BranchSlot::Unloaded(h) => **h,
            slot @ (BranchSlot::Inner(_) | BranchSlot::Leaf(_)) => {
                let actual = decoded.hash();
                let existing_hash = slot.hash();
                if existing_hash == actual {
                    return Ok(());
                }
                return Err(SHAMapError::HashMismatch {
                    expected: existing_hash,
                    actual,
                });
            }
        };

        let actual = decoded.hash();
        if actual != expected {
            return Err(SHAMapError::HashMismatch { expected, actual });
        }

        let new_slot = synced_slot(decoded, id, expected_kind)?;

        let inner_mut = InnerNode::make_mut_preserve_hash(inner);
        inner_mut.branches[branch] = new_slot;
        inner_mut.refresh_has_unloaded();
        return Ok(());
    }

    match &inner.branches[branch] {
        BranchSlot::Empty => Err(SHAMapError::InvalidState(
            "ancestor branch is empty during sync",
        )),
        BranchSlot::Unloaded(h) => Err(SHAMapError::MissingNode { hash: **h }),
        BranchSlot::Leaf(_) => Err(SHAMapError::InvalidState(
            "ancestor slot is a leaf during sync",
        )),
        BranchSlot::Inner(_) => {
            let inner_mut = InnerNode::make_mut_preserve_hash(inner);
            let BranchSlot::Inner(child_inner) = &mut inner_mut.branches[branch] else {
                unreachable!("checked Inner");
            };
            let res = insert_synced_node(
                child_inner,
                depth + 1,
                id,
                target_depth,
                expected_kind,
                decoded,
            );
            inner_mut.refresh_has_unloaded();
            res
        }
    }
}

/// Builds the loaded slot for a node at `id` whose hash the caller has already
/// checked against the hash its parent holds. A leaf must be of the map's kind
/// and its key must lie under `id`.
pub(crate) fn synced_slot(
    decoded: DecodedNode,
    id: &SHAMapNodeID,
    expected_kind: SHAMapKind,
) -> Result<BranchSlot, SHAMapError> {
    match decoded {
        DecodedNode::Inner { child_hashes, hash } => {
            if id.depth() >= MAX_DEPTH {
                return Err(SHAMapError::DepthExceeded);
            }
            let node = InnerNode::from_child_hashes(&child_hashes);
            let _ = node.cached_hash.set(hash);
            Ok(BranchSlot::Inner(Arc::new(node)))
        }
        DecodedNode::InnerV2 { .. } => Err(SHAMapError::InvalidPrefixedNode(
            "v2 INR\\0 inner nodes are not supported in v1 SHAMap".to_owned(),
        )),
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
            Ok(BranchSlot::Leaf(Arc::new(LeafNode {
                kind,
                key,
                data,
                hash,
            })))
        }
    }
}

fn load_branch_slot<E, F>(
    kind: SHAMapKind,
    expected_hash: [u8; 32],
    node_id: SHAMapNodeID,
    base_slot: Option<&BranchSlot>,
    fetch: &F,
) -> Result<BranchSlot, E>
where
    E: From<SHAMapError>,
    F: Fn(&[u8; 32]) -> Result<DecodedNode, E>,
{
    if let Some(bs) = base_slot {
        if !matches!(bs, BranchSlot::Unloaded(_)) && bs.hash() == expected_hash {
            return Ok(bs.clone());
        }
    }

    let decoded = fetch(&expected_hash)?;
    let actual_hash = decoded.hash();
    if actual_hash != expected_hash {
        return Err(SHAMapError::HashMismatch {
            expected: expected_hash,
            actual: actual_hash,
        }
        .into());
    }

    match decoded {
        DecodedNode::Leaf { .. } => synced_slot(decoded, &node_id, kind).map_err(E::from),
        DecodedNode::InnerV2 { .. } => Err(SHAMapError::InvalidPrefixedNode(
            "v2 INR\\0 inner nodes are not supported in v1 SHAMap".to_owned(),
        )
        .into()),
        DecodedNode::Inner { child_hashes, hash } => {
            if node_id.depth() >= MAX_DEPTH {
                return Err(SHAMapError::InvalidState("SHAMap depth exceeds MAX_DEPTH").into());
            }
            let base_inner = match base_slot {
                Some(BranchSlot::Inner(bi)) => Some(bi.as_ref()),
                _ => None,
            };
            let mut branches: [BranchSlot; BRANCH_FACTOR] =
                std::array::from_fn(|_| BranchSlot::Empty);
            for (idx, &ch) in child_hashes.iter().enumerate() {
                if ch == [0u8; 32] {
                    continue;
                }
                let child_id = node_id.child(idx as u8).map_err(E::from)?;
                let child_base = base_inner.map(|bi| &bi.branches[idx]);
                branches[idx] = load_branch_slot(kind, ch, child_id, child_base, fetch)?;
            }
            let cached_hash = OnceLock::new();
            let _ = cached_hash.set(hash);
            Ok(BranchSlot::Inner(Arc::new(InnerNode {
                branches,
                cached_hash,
                has_unloaded: false,
            })))
        }
    }
}

/// Bounded node-count and serialized-byte budget used by [`SHAMap::get_node_fat_bounded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FatBudget {
    max_nodes: usize,
    max_bytes: usize,
    total_bytes: usize,
    count: usize,
    exhausted: bool,
}

impl FatBudget {
    /// Creates a new fat-node budget capped at `max_nodes` nodes and `max_bytes` wire bytes.
    #[must_use]
    pub const fn new(max_nodes: usize, max_bytes: usize) -> Self {
        Self {
            max_nodes,
            max_bytes,
            total_bytes: 0,
            count: 0,
            exhausted: false,
        }
    }

    /// Returns the remaining serialized byte budget.
    #[must_use]
    pub const fn remaining_bytes(&self) -> usize {
        self.max_bytes.saturating_sub(self.total_bytes)
    }

    /// Returns `true` once any node-count or byte-budget limit has been reached.
    #[must_use]
    pub const fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    /// Returns the number of nodes accepted into this budget so far.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Returns the total serialized wire bytes accepted into this budget so far.
    #[must_use]
    pub const fn bytes(&self) -> usize {
        self.total_bytes
    }

    /// Latches the budget as exhausted so all subsequent pushes are rejected.
    pub fn mark_exhausted(&mut self) {
        self.exhausted = true;
    }

    /// Reserves space for a single node of `wire_len` bytes against the budget.
    /// Latches `is_exhausted()` and returns `false` if the node-count or byte cap would be exceeded.
    pub fn try_reserve(&mut self, wire_len: usize) -> bool {
        if self.exhausted || self.count >= self.max_nodes {
            self.exhausted = true;
            return false;
        }
        let Some(new_bytes) = self.total_bytes.checked_add(wire_len) else {
            self.exhausted = true;
            return false;
        };
        if new_bytes > self.max_bytes {
            self.exhausted = true;
            return false;
        }
        self.total_bytes = new_bytes;
        self.count += 1;
        true
    }

    /// Attempts to push `(id, wire)` into `out` if within `max_nodes` and `max_bytes`.
    pub fn try_push(
        &mut self,
        out: &mut Vec<(SHAMapNodeID, Vec<u8>)>,
        id: SHAMapNodeID,
        wire: Vec<u8>,
    ) -> bool {
        if out.len() >= self.max_nodes || !self.try_reserve(wire.len()) {
            self.exhausted = true;
            return false;
        }
        out.push((id, wire));
        true
    }
}

fn collect_fat_inner(
    id: SHAMapNodeID,
    inner: &InnerNode,
    depth: u32,
    fat_leaves: bool,
    budget: &mut FatBudget,
    out: &mut Vec<(SHAMapNodeID, Vec<u8>)>,
) -> Result<(), SHAMapError> {
    if !budget.try_push(out, id, inner.serialize_for_wire()) {
        return Ok(());
    }
    if depth == 0 || out.len() >= budget.max_nodes {
        return Ok(());
    }
    let next_depth = depth - 1;

    for (branch, slot) in inner.branches.iter().enumerate() {
        if budget.exhausted || out.len() >= budget.max_nodes {
            break;
        }
        match slot {
            BranchSlot::Empty => {}
            BranchSlot::Unloaded(hash) => {
                return Err(SHAMapError::MissingNode { hash: **hash });
            }
            BranchSlot::Leaf(leaf) => {
                if fat_leaves {
                    if leaf.data.len() > budget.remaining_bytes() {
                        budget.exhausted = true;
                        break;
                    }
                    let child_id = id.child(branch as u8)?;
                    if !budget.try_push(out, child_id, leaf.serialize_for_wire()) {
                        break;
                    }
                }
            }
            BranchSlot::Inner(child_inner) => {
                let child_id = id.child(branch as u8)?;
                collect_fat_inner(child_id, child_inner, next_depth, fat_leaves, budget, out)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod fat_tests {
    use super::*;

    #[test]
    fn get_node_fat_bounded_enforces_byte_and_node_caps() {
        let mut map = SHAMap::new(SHAMapKind::State);
        let payload = vec![0xABu8; 200 * 1024]; // 200 KiB per leaf
        for i in 0u8..64 {
            let mut key = [0u8; 32];
            // Place all 64 leaves under branch 0 at root, fanned out across depth-1/depth-2.
            key[0] = i / 16; // nibbles: 0x00..0x03 -> all share top nibble 0!
            key[1] = (i % 16) << 4;
            key[2] = i;
            map.put(key, payload.clone()).unwrap();
        }

        let max_nodes = 16;
        let max_bytes = 1_048_576; // 1 MiB
        let nodes = map
            .get_node_fat_bounded(&SHAMapNodeID::root(), 3, true, max_nodes, max_bytes)
            .unwrap();
        let total_bytes: usize = nodes.iter().map(|(_, w)| w.len()).sum();
        assert!(!nodes.is_empty());
        assert!(
            nodes.len() <= max_nodes,
            "returned {} nodes, expected <= {max_nodes}",
            nodes.len()
        );
        assert!(
            total_bytes <= max_bytes,
            "returned {total_bytes} bytes, expected <= {max_bytes}"
        );

        // Node-count cap also stops traversal early.
        let capped_nodes = map
            .get_node_fat_bounded(&SHAMapNodeID::root(), 3, true, 3, usize::MAX)
            .unwrap();
        assert_eq!(capped_nodes.len(), 3);

        // Zero budget returns empty immediately.
        assert!(map
            .get_node_fat_bounded(&SHAMapNodeID::root(), 3, true, 0, max_bytes)
            .unwrap()
            .is_empty());
        assert!(map
            .get_node_fat_bounded(&SHAMapNodeID::root(), 3, true, max_nodes, 0)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn unhydrated_syncing_map_fails_closed_across_apis() {
        let expected = [0x42u8; 32];
        let key = [0x11u8; 32];
        let empty = SHAMap::new(SHAMapKind::State);
        let mut map = SHAMap::new_syncing(SHAMapKind::State, expected);

        assert!(!map.is_complete());
        assert!(matches!(
            map.try_get(&key),
            Err(SHAMapError::MissingNode { hash }) if hash == expected
        ));
        assert!(matches!(
            map.try_diff(&empty),
            Err(SHAMapError::MissingNode { hash }) if hash == expected
        ));
        assert!(matches!(
            empty.try_diff(&map),
            Err(SHAMapError::MissingNode { hash }) if hash == expected
        ));
        assert!(matches!(
            map.verify_deep(),
            Err(SHAMapError::MissingNode { hash }) if hash == expected
        ));
        assert!(matches!(
            map.visit_nodes(|_| true),
            Err(SHAMapError::MissingNode { hash }) if hash == expected
        ));
        assert!(matches!(
            map.visit_new_nodes(Some(&empty), |_| true),
            Err(SHAMapError::MissingNode { hash }) if hash == expected
        ));
        assert!(matches!(
            map.get_node_fat_bounded(&SHAMapNodeID::root(), 1, true, 16, 1024),
            Err(SHAMapError::MissingNode { hash }) if hash == expected
        ));
        assert!(matches!(
            map.prove(&key),
            Err(SHAMapError::MissingNode { hash }) if hash == expected
        ));

        // Remains incomplete and fails closed even after set_immutable() / immutable_snapshot().
        let snap = map.immutable_snapshot();
        map.set_immutable();
        for m in [&map, &snap] {
            assert!(!m.is_complete());
            assert!(matches!(
                m.try_get(&key),
                Err(SHAMapError::MissingNode { hash }) if hash == expected
            ));
            assert!(matches!(
                m.try_diff(&empty),
                Err(SHAMapError::MissingNode { hash }) if hash == expected
            ));
            assert!(matches!(
                m.verify_deep(),
                Err(SHAMapError::MissingNode { hash }) if hash == expected
            ));
            assert!(matches!(
                m.get_node_fat_bounded(&SHAMapNodeID::root(), 1, true, 16, 1024),
                Err(SHAMapError::MissingNode { hash }) if hash == expected
            ));
            assert!(matches!(
                m.prove(&key),
                Err(SHAMapError::MissingNode { hash }) if hash == expected
            ));
        }
    }

    #[test]
    fn add_root_node_prefixed_rejects_v2_inr_inner_node() {
        let mut child_hashes = [[0u8; 32]; BRANCH_FACTOR];
        child_hashes[0] = [0x11u8; 32];
        child_hashes[5] = [0x22u8; 32];
        let h_v2 = crate::node::compute_inner_hash_v2(&child_hashes);

        let mut inr_bytes = Vec::new();
        inr_bytes.extend_from_slice(&xrpl_crypto::HashPrefix::InnerNodeV2.as_bytes());
        let mask: u16 = (1 << 0) | (1 << 5);
        inr_bytes.extend_from_slice(&mask.to_be_bytes());
        inr_bytes.extend_from_slice(&child_hashes[0]);
        inr_bytes.extend_from_slice(&child_hashes[5]);

        let decoded = DecodedNode::from_prefixed_bytes(&inr_bytes).unwrap();
        assert!(matches!(decoded, DecodedNode::InnerV2 { hash, .. } if hash == h_v2));

        let mut map = SHAMap::new_syncing(SHAMapKind::State, h_v2);
        assert!(map.add_root_node_prefixed(&inr_bytes).is_err());
        assert!(!map.is_complete());
    }

    #[test]
    fn node_cache_insert_leaf_grafts_tx_no_meta_and_rejects_mismatched_key() {
        let mut donor = SHAMap::new(SHAMapKind::TransactionNoMeta);
        let tx_a = b"tx-payload-alpha".to_vec();
        let tx_b = b"tx-payload-beta".to_vec();
        let key_a =
            crate::node::compute_leaf_hash(SHAMapKind::TransactionNoMeta, &[0u8; 32], &tx_a);
        let key_b =
            crate::node::compute_leaf_hash(SHAMapKind::TransactionNoMeta, &[0u8; 32], &tx_b);
        donor.put(key_a, tx_a.clone()).unwrap();
        donor.put(key_b, tx_b.clone()).unwrap();

        let mut cache = SHAMapNodeCache::new(SHAMapKind::TransactionNoMeta, 16);
        assert!(!cache.insert_leaf([0xFFu8; 32], tx_a.clone()));
        assert!(cache.is_empty());
        assert!(cache.insert_leaf(key_a, tx_a.clone()));
        assert!(cache.insert_leaf(key_b, tx_b.clone()));
        assert_eq!(cache.len(), 2);

        let mut syncing = SHAMap::new_syncing(SHAMapKind::TransactionNoMeta, donor.root_hash());
        let root_nodes = donor.get_node_fat(&SHAMapNodeID::root(), 0, false).unwrap();
        syncing.add_root_node_wire(&root_nodes[0].1).unwrap();
        let grafted = syncing.graft_from_cache(&cache);
        assert!(grafted >= 1);
        assert!(syncing.is_complete());
        assert_eq!(syncing.get(&key_a), Some(tx_a.as_slice()));
        assert_eq!(syncing.get(&key_b), Some(tx_b.as_slice()));
    }

    #[test]
    fn node_cache_enforces_max_bytes_across_index_map_and_insert_leaf() {
        let max_bytes = 2_048;
        let mut cache =
            SHAMapNodeCache::with_max_bytes(SHAMapKind::TransactionNoMeta, 1_024, max_bytes);
        assert_eq!(cache.max_bytes(), max_bytes);
        assert_eq!(cache.total_bytes(), 0);

        // 1) Oversized single leaf (> max_bytes) is rejected without evicting existing entries.
        let small_tx = vec![0x11u8; 512];
        let small_key =
            crate::node::compute_leaf_hash(SHAMapKind::TransactionNoMeta, &[0u8; 32], &small_tx);
        assert!(cache.insert_leaf(small_key, small_tx));
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.total_bytes(), 512);

        let huge_tx = vec![0x22u8; max_bytes + 1];
        let huge_key =
            crate::node::compute_leaf_hash(SHAMapKind::TransactionNoMeta, &[0u8; 32], &huge_tx);
        assert!(!cache.insert_leaf(huge_key, huge_tx));
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.total_bytes(), 512);

        // 2) Repeated `insert_leaf` calls evict oldest entries to stay <= max_bytes.
        for i in 0u8..12 {
            let mut payload = vec![i; 600];
            payload[0] = i;
            let key =
                crate::node::compute_leaf_hash(SHAMapKind::TransactionNoMeta, &[0u8; 32], &payload);
            assert!(cache.insert_leaf(key, payload));
            assert!(
                cache.total_bytes() <= max_bytes,
                "total_bytes {} exceeded max_bytes {max_bytes}",
                cache.total_bytes()
            );
        }
        // At 600 bytes per leaf and max_bytes = 2048, at most 3 leaves (1800 bytes) fit.
        assert_eq!(cache.len(), 3);
        assert_eq!(cache.total_bytes(), 1_800);

        // 3) `index_map` (inner + leaf inserts) also respects max_bytes and evicts oldest entries.
        let mut donor = SHAMap::new(SHAMapKind::TransactionNoMeta);
        for i in 0u8..20 {
            let mut payload = vec![0xA0u8.wrapping_add(i); 400];
            payload[0] = i;
            let key =
                crate::node::compute_leaf_hash(SHAMapKind::TransactionNoMeta, &[0u8; 32], &payload);
            donor.put(key, payload).unwrap();
        }
        cache.index_map(&donor);
        assert!(cache.total_bytes() <= max_bytes);
        assert!(!cache.is_empty());

        // 4) `set_max_entries` evicts down to the new cap and keeps total_bytes accurate.
        cache.set_max_entries(2);
        assert!(cache.len() <= 2);
        assert!(cache.total_bytes() <= max_bytes);
    }

    #[test]
    fn node_cache_insert_leaf_rejects_empty_payload() {
        for kind in [
            SHAMapKind::State,
            SHAMapKind::TransactionNoMeta,
            SHAMapKind::TransactionWithMeta,
        ] {
            let mut cache = SHAMapNodeCache::with_max_bytes(kind, 64, 64 * 1024);
            let key = crate::node::compute_leaf_hash(kind, &[0x11u8; 32], &[]);
            assert!(!cache.insert_leaf(key, Vec::new()));
            assert!(cache.is_empty());
            assert_eq!(cache.total_bytes(), 0);
        }
    }
}
