//! Exclusive root-child owners for sync apply.
//!
//! [`SHAMap::detach_for_sync`] consumes a syncing map whose root has been
//! checked against its header hash. It returns the root commitment and one
//! entry per root child. A child that is empty, or that a local base map
//! already holds, is settled on the spot. Every other child becomes a
//! [`SyncShard`], which is not `Clone`: one owner applies nodes under it, and
//! no code path reaches a sibling branch or the root from it.
//!
//! The root is not a node while its children are out. It is a hash, kept by
//! [`DetachedRoot`]. [`DetachedRoot::attach`] builds a new root from sealed
//! branches and accepts it only when the hash computed from those branches is
//! the commitment. A branch is sealed by [`SyncShard::seal`], which walks the
//! branch, recomputes every inner hash from its children and refuses a branch
//! that still has an unloaded node.

use std::collections::HashSet;
use std::sync::Arc;

use crate::error::SHAMapError;
use crate::map::{SHAMap, SHAMapState};
use crate::node::{compute_inner_hash, BranchSlot, DecodedNode, InnerNode, SHAMapKind};
use crate::node_id::{select_branch, SHAMapNodeID, BRANCH_FACTOR};
use crate::sync::{insert_synced_node, synced_slot};

/// Encoding of the node bytes handed to [`SyncShard::apply`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeEncoding {
    /// `TMLedgerData` wire bytes, with a trailing node type byte.
    Wire,
    /// `NodeStore` bytes, with a leading hash prefix.
    Prefixed,
}

/// Looks up a node this process already holds, by hash, as `NodeStore`-prefixed bytes.
pub type LocalNodes<'a> = &'a dyn Fn(&[u8; 32]) -> Option<Vec<u8>>;

/// External base predicate `(depth, path, hash) -> bool` that returns `true` when an
/// external state store (e.g. Bonneville `FlatState`) already holds the exact subtree
/// `hash` at `(depth, path)`, allowing `SyncShard` to prune that subtree in `O(1)`
/// without expanding it into an in-RAM `SHAMap`.
pub type ExternalBase = Arc<dyn Fn(u8, &[u8; 32], &[u8; 32]) -> bool + Send + Sync>;

/// What one batch did to a shard.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShardApply {
    /// Nodes linked into the branch.
    pub applied: usize,
    /// Nodes the branch already held with the same hash. Nothing was replaced.
    pub duplicates: usize,
    /// Nodes whose parent was still missing after the rest of the batch was applied.
    pub orphaned: usize,
    /// Nodes that would not decode, or that sit where this tree has no branch.
    pub rejected: usize,
}

/// What a shard still needs, after sharing and local loading.
#[derive(Debug, Clone, Default)]
pub struct ShardFrontier {
    /// Unloaded nodes in this branch, depth first, up to the requested cap.
    pub missing: Vec<(SHAMapNodeID, [u8; 32])>,
    /// Subtrees shared from the base map during this pass.
    pub grafted: usize,
    /// Nodes read from the local source during this pass.
    pub loaded_local: usize,
    /// No unloaded node is known in this branch. A hint: only
    /// [`SyncShard::seal`] establishes it.
    pub complete: bool,
}

/// One root child, exclusively owned.
pub struct SyncShard {
    kind: SHAMapKind,
    branch: u8,
    /// Hash the verified root holds for this child.
    expected: [u8; 32],
    slot: BranchSlot,
    /// The base map's child at this branch. Shared, never written.
    base: Option<BranchSlot>,
    /// Optional external base predicate (e.g. Bonneville `FlatState::slot_hash_at`)
    /// used to prune unchanged subtrees in `O(1)` without an in-RAM `SHAMap`.
    external_base: Option<ExternalBase>,
    /// Hashes on the current frontier that the local source did not have.
    local_misses: HashSet<[u8; 32]>,
    failed: bool,
}

impl std::fmt::Debug for SyncShard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncShard")
            .field("kind", &self.kind)
            .field("branch", &self.branch)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

enum Located {
    ParentMissing,
    NoSuchPosition,
    Loaded([u8; 32]),
    Unloaded([u8; 32]),
}

enum Step {
    Applied,
    Duplicate,
    Rejected,
    Deferred(Vec<u8>),
}

impl SyncShard {
    /// Root-child index, `0..=15`.
    #[must_use]
    pub const fn branch(&self) -> u8 {
        self.branch
    }

    /// Kind of the map this branch belongs to.
    #[must_use]
    pub const fn kind(&self) -> SHAMapKind {
        self.kind
    }

    /// Hash the verified root holds for this child.
    #[must_use]
    pub const fn expected_hash(&self) -> [u8; 32] {
        self.expected
    }

    /// `true` while no unloaded node is known in this branch. A hint for
    /// scheduling; [`Self::seal`] is the check.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        if self.failed {
            return false;
        }
        match &self.slot {
            BranchSlot::Empty | BranchSlot::Leaf(_) => true,
            BranchSlot::Unloaded(_) => false,
            BranchSlot::Inner(inner) => !inner.has_unloaded,
        }
    }

    /// Installs an external base predicate (e.g. Bonneville `FlatState`) used to
    /// prune unchanged subtrees in `O(1)` during `frontier()` and `seal()`.
    pub fn set_external_base(&mut self, external_base: Option<ExternalBase>) {
        self.external_base = external_base;
    }

    /// `true` once this shard has observed a structurally corrupt node (prefix/kind mismatch
    /// against a hash-matched parent commitment). Peer `HashMismatch` replies do not latch this.
    #[must_use]
    pub const fn has_failed(&self) -> bool {
        self.failed
    }

    #[cfg(test)]
    pub(super) fn slot_mut(&mut self) -> &mut BranchSlot {
        &mut self.slot
    }

    /// Applies nodes that belong to this branch. Takes the bytes by value: a
    /// leaf payload is kept in the buffer it arrived in.
    ///
    /// Parents are applied before their descendants whatever order the batch
    /// is in. A node whose parent is not loaded waits until the rest of the
    /// batch is in and is tried once more; if the parent is still missing it is
    /// counted in [`ShardApply::orphaned`] and dropped.
    ///
    /// A node the branch already holds is compared by hash and left alone, so
    /// nodes loaded below it stay loaded.
    ///
    /// # Errors
    ///
    /// Returns [`SHAMapError::HashMismatch`] if a node's hash is not the hash
    /// its parent holds, and [`SHAMapError::InvalidState`] if a node is the
    /// root, belongs to another branch, or is a leaf of the wrong kind or
    /// position. On error, no nodes from the batch remain linked.
    pub fn apply(
        &mut self,
        mut nodes: Vec<(SHAMapNodeID, Vec<u8>)>,
        encoding: NodeEncoding,
    ) -> Result<ShardApply, SHAMapError> {
        if self.failed {
            return Err(SHAMapError::InvalidState(
                "shard already refused a node; the fetch must stop",
            ));
        }
        nodes.sort_by_key(|(id, _)| id.depth());
        let snapshot = self.slot.clone();
        let result = self.apply_batch(nodes, encoding);
        if result.is_err() {
            self.slot = snapshot;
        }
        result
    }

    fn apply_batch(
        &mut self,
        nodes: Vec<(SHAMapNodeID, Vec<u8>)>,
        encoding: NodeEncoding,
    ) -> Result<ShardApply, SHAMapError> {
        let mut out = ShardApply::default();
        let mut deferred: Vec<(SHAMapNodeID, Vec<u8>)> = Vec::new();
        for (id, bytes) in nodes {
            match self.apply_one(&id, bytes, encoding)? {
                Step::Applied => out.applied += 1,
                Step::Duplicate => out.duplicates += 1,
                Step::Rejected => out.rejected += 1,
                Step::Deferred(bytes) => deferred.push((id, bytes)),
            }
        }
        for (id, bytes) in deferred {
            match self.apply_one(&id, bytes, encoding)? {
                Step::Applied => out.applied += 1,
                Step::Duplicate => out.duplicates += 1,
                Step::Rejected => out.rejected += 1,
                Step::Deferred(_) => out.orphaned += 1,
            }
        }
        Ok(out)
    }

    fn apply_one(
        &mut self,
        id: &SHAMapNodeID,
        bytes: Vec<u8>,
        encoding: NodeEncoding,
    ) -> Result<Step, SHAMapError> {
        if id.is_root() {
            return Err(SHAMapError::InvalidState(
                "a shard must not be given the root",
            ));
        }
        if select_branch(0, id.node_id()) != self.branch {
            return Err(SHAMapError::InvalidState(
                "node does not belong to this shard",
            ));
        }
        let located = self.locate(id);
        if matches!(located, Located::ParentMissing) {
            return Ok(Step::Deferred(bytes));
        }
        if matches!(located, Located::NoSuchPosition) {
            return Ok(Step::Rejected);
        }
        let decoded = match encoding {
            NodeEncoding::Wire => DecodedNode::from_wire_vec(bytes),
            NodeEncoding::Prefixed => DecodedNode::from_prefixed_bytes(&bytes),
        };
        let Ok(decoded) = decoded else {
            return Ok(Step::Rejected);
        };
        let actual = decoded.hash();
        let expected = match located {
            Located::Loaded(existing) => {
                if existing == actual {
                    return Ok(Step::Duplicate);
                }
                // Peer supplied a node whose hash does not match the parent's commitment;
                // the shard itself is untouched, so reject the bad peer without poisoning
                // retries against honest peers.
                return Err(SHAMapError::HashMismatch {
                    expected: existing,
                    actual,
                });
            }
            Located::Unloaded(expected) => expected,
            Located::ParentMissing | Located::NoSuchPosition => unreachable!("returned above"),
        };
        if actual != expected {
            return Err(SHAMapError::HashMismatch { expected, actual });
        }
        let linked = if id.depth() == 1 {
            synced_slot(decoded, id, self.kind).map(|slot| self.slot = slot)
        } else if let BranchSlot::Inner(inner) = &mut self.slot {
            insert_synced_node(inner, 1, id, id.depth(), self.kind, decoded)
        } else {
            Err(SHAMapError::InvalidState("shard root is not an inner node"))
        };
        if let Err(e) = linked {
            self.failed = true;
            return Err(e);
        }
        Ok(Step::Applied)
    }

    /// Finds the slot `id` names without writing anything.
    fn locate(&self, id: &SHAMapNodeID) -> Located {
        let mut slot = &self.slot;
        for depth in 1..id.depth() {
            match slot {
                BranchSlot::Inner(inner) => {
                    slot = &inner.branches[select_branch(depth, id.node_id()) as usize];
                }
                BranchSlot::Unloaded(_) => return Located::ParentMissing,
                BranchSlot::Empty | BranchSlot::Leaf(_) => return Located::NoSuchPosition,
            }
        }
        match slot {
            BranchSlot::Empty => Located::NoSuchPosition,
            BranchSlot::Unloaded(hash) => Located::Unloaded(**hash),
            loaded @ (BranchSlot::Inner(_) | BranchSlot::Leaf(_)) => Located::Loaded(loaded.hash()),
        }
    }

    /// Fills what can be filled without a peer, then lists what is left.
    ///
    /// An unloaded node the base map holds at the same position with the same
    /// hash is shared from the base by `Arc`. The base is never written: a
    /// shared subtree is complete, so nothing is ever inserted below it. An
    /// unloaded node `local` returns is decoded, checked against the hash its
    /// parent holds, and linked. Only what remains is reported, depth first,
    /// up to `max` entries.
    pub fn frontier(&mut self, max: usize, local: Option<LocalNodes<'_>>) -> ShardFrontier {
        let mut walk = FrontierWalk {
            kind: self.kind,
            max,
            local,
            external_base: self.external_base.as_ref(),
            missing: Vec::new(),
            grafted: 0,
            loaded_local: 0,
            has_unresolved: false,
            known_misses: std::mem::take(&mut self.local_misses),
            misses: HashSet::new(),
        };
        if !self.failed {
            if let Ok(id) = SHAMapNodeID::root().child(self.branch) {
                walk.visit(&mut self.slot, id, self.base.as_ref());
            }
        }
        self.local_misses = walk.misses;
        let complete = if self.external_base.is_some() {
            !self.failed && !walk.has_unresolved
        } else {
            self.is_complete()
        };
        ShardFrontier {
            missing: walk.missing,
            grafted: walk.grafted,
            loaded_local: walk.loaded_local,
            complete,
        }
    }

    /// Checks the whole branch and gives it up for attaching.
    ///
    /// Every inner node that is not the base map's own node is hashed again
    /// from its children, so a hash carried over from before a write cannot
    /// stand in for the content. Leaves are checked for kind and position; a
    /// leaf is never written after it is built, so its payload is not hashed a
    /// second time. The branch hash that comes out must be the hash the
    /// verified root holds for this child.
    ///
    /// # Errors
    ///
    /// [`SealError::Incomplete`] hands the shard back when a node is still
    /// unloaded. [`SealError::Corrupt`] means the content does not hash to the
    /// commitment; the fetch must stop.
    pub fn seal(self) -> Result<SealedBranch, SealError> {
        if self.failed {
            return Err(SealError::Corrupt(SHAMapError::InvalidState(
                "shard refused a node; the fetch must stop",
            )));
        }
        let Ok(id) = SHAMapNodeID::root().child(self.branch) else {
            return Err(SealError::Corrupt(SHAMapError::InvalidNodeId));
        };
        match verify_slot(
            &self.slot,
            &id,
            self.base.as_ref(),
            self.external_base.as_ref(),
            self.kind,
        ) {
            Ok(hash) if hash == self.expected => Ok(SealedBranch {
                branch: self.branch,
                hash,
                slot: self.slot,
            }),
            Ok(actual) => Err(SealError::Corrupt(SHAMapError::HashMismatch {
                expected: self.expected,
                actual,
            })),
            Err(Unverified::Incomplete(_)) => Err(SealError::Incomplete(Box::new(self))),
            Err(Unverified::Corrupt(e)) => Err(SealError::Corrupt(e)),
        }
    }
}

/// Why [`SyncShard::seal`] did not produce a branch.
#[derive(Debug)]
pub enum SealError {
    /// A node is still unloaded. The shard is handed back unchanged.
    Incomplete(Box<SyncShard>),
    /// The branch does not hash to the commitment.
    Corrupt(SHAMapError),
}

/// A root child that was checked and can be attached. Built only by
/// [`SyncShard::seal`] and [`SHAMap::detach_for_sync`].
#[derive(Debug)]
pub struct SealedBranch {
    branch: u8,
    hash: [u8; 32],
    slot: BranchSlot,
}

impl SealedBranch {
    /// Root-child index, `0..=15`.
    #[must_use]
    pub const fn branch(&self) -> u8 {
        self.branch
    }

    /// Hash of the branch. All zero for an empty branch.
    #[must_use]
    pub const fn hash(&self) -> [u8; 32] {
        self.hash
    }
}

struct FrontierWalk<'a> {
    kind: SHAMapKind,
    max: usize,
    local: Option<LocalNodes<'a>>,
    external_base: Option<&'a ExternalBase>,
    missing: Vec<(SHAMapNodeID, [u8; 32])>,
    grafted: usize,
    loaded_local: usize,
    has_unresolved: bool,
    known_misses: HashSet<[u8; 32]>,
    misses: HashSet<[u8; 32]>,
}

impl FrontierWalk<'_> {
    /// Returns `true` if `slot` still has any unresolved (non-pruned) unloaded node.
    fn visit(
        &mut self,
        slot: &mut BranchSlot,
        id: SHAMapNodeID,
        base: Option<&BranchSlot>,
    ) -> bool {
        match slot {
            BranchSlot::Empty | BranchSlot::Leaf(_) => false,
            BranchSlot::Unloaded(hash) => {
                let hash = **hash;
                if self
                    .external_base
                    .is_some_and(|ext| ext(id.depth(), id.node_id(), &hash))
                {
                    self.grafted += 1;
                    false
                } else if let Some(shared) = graftable(base, &hash) {
                    *slot = shared;
                    self.grafted += 1;
                    false
                } else if let Some(loaded) = self.load_local(&id, &hash) {
                    *slot = loaded;
                    self.loaded_local += 1;
                    // A stored inner node names children that may be stored too.
                    self.visit(slot, id, base)
                } else {
                    self.has_unresolved = true;
                    if self.missing.len() < self.max {
                        self.missing.push((id, hash));
                    }
                    true
                }
            }
            BranchSlot::Inner(node) => {
                if !node.has_unloaded {
                    return false;
                }
                let base_inner = match base {
                    Some(BranchSlot::Inner(base_node)) => {
                        if Arc::ptr_eq(node, base_node) {
                            return false;
                        }
                        Some(&**base_node)
                    }
                    _ => None,
                };
                let inner = InnerNode::make_mut_preserve_hash(node);
                let mut any_unresolved = false;
                for branch in 0..BRANCH_FACTOR {
                    if self.missing.len() >= self.max {
                        self.has_unresolved = true;
                        any_unresolved = true;
                        break;
                    }
                    let Ok(child_id) = id.child(branch as u8) else {
                        continue;
                    };
                    let base_child = base_inner.map(|b| &b.branches[branch]);
                    if self.visit(&mut inner.branches[branch], child_id, base_child) {
                        any_unresolved = true;
                    }
                }
                inner.refresh_has_unloaded();
                any_unresolved
            }
        }
    }

    fn load_local(&mut self, id: &SHAMapNodeID, hash: &[u8; 32]) -> Option<BranchSlot> {
        let local = self.local?;
        if self.known_misses.contains(hash) {
            self.misses.insert(*hash);
            return None;
        }
        let found = local(hash)
            .and_then(|bytes| DecodedNode::from_prefixed_bytes(&bytes).ok())
            .filter(|decoded| decoded.hash() == *hash)
            .and_then(|decoded| synced_slot(decoded, id, self.kind).ok());
        if found.is_none() {
            self.misses.insert(*hash);
        }
        found
    }
}

/// The base node to share for an unloaded slot of `hash`, if the base has it.
fn graftable(base: Option<&BranchSlot>, hash: &[u8; 32]) -> Option<BranchSlot> {
    match base? {
        BranchSlot::Inner(node) if !node.has_unloaded && node.hash() == *hash => {
            Some(BranchSlot::Inner(Arc::clone(node)))
        }
        BranchSlot::Leaf(leaf) if leaf.hash == *hash => Some(BranchSlot::Leaf(Arc::clone(leaf))),
        _ => None,
    }
}

enum Unverified {
    Incomplete([u8; 32]),
    Corrupt(SHAMapError),
}

/// Hash of `slot` computed from what is under it. A cached inner hash is
/// compared with the result, never returned in its place, except for a node
/// that is the base map's own node at the same position.
fn verify_slot(
    slot: &BranchSlot,
    id: &SHAMapNodeID,
    base: Option<&BranchSlot>,
    external_base: Option<&ExternalBase>,
    kind: SHAMapKind,
) -> Result<[u8; 32], Unverified> {
    match slot {
        BranchSlot::Empty => Ok([0u8; 32]),
        BranchSlot::Unloaded(hash) => {
            if external_base.is_some_and(|ext| ext(id.depth(), id.node_id(), hash)) {
                Ok(**hash)
            } else {
                Err(Unverified::Incomplete(**hash))
            }
        }
        BranchSlot::Leaf(leaf) => {
            if leaf.kind != kind {
                return Err(Unverified::Corrupt(SHAMapError::InvalidState(
                    "synced leaf kind does not match SHAMapKind",
                )));
            }
            if !id.is_prefix_of(&leaf.key) {
                return Err(Unverified::Corrupt(SHAMapError::InvalidState(
                    "synced leaf key does not match its position",
                )));
            }
            Ok(leaf.hash)
        }
        BranchSlot::Inner(node) => {
            let base_inner = match base {
                Some(BranchSlot::Inner(base_node)) => {
                    if Arc::ptr_eq(node, base_node) {
                        return Ok(node.hash());
                    }
                    Some(&**base_node)
                }
                _ => None,
            };
            let mut child_hashes = [[0u8; 32]; BRANCH_FACTOR];
            for (branch, child) in node.branches.iter().enumerate() {
                if child.is_empty() {
                    continue;
                }
                let child_id = id
                    .child(branch as u8)
                    .map_err(|_| Unverified::Corrupt(SHAMapError::DepthExceeded))?;
                let base_child = base_inner.map(|b| &b.branches[branch]);
                child_hashes[branch] =
                    verify_slot(child, &child_id, base_child, external_base, kind)?;
            }
            let actual = compute_inner_hash(&child_hashes);
            if actual == [0u8; 32] {
                return Err(Unverified::Corrupt(SHAMapError::InvalidState(
                    "synced inner node has no children",
                )));
            }
            if let Some(cached) = node.cached_hash.get() {
                if *cached != actual {
                    return Err(Unverified::Corrupt(SHAMapError::HashMismatch {
                        expected: *cached,
                        actual,
                    }));
                }
            }
            Ok(actual)
        }
    }
}

/// The root of a syncing map while its children are handed out: the header
/// hash and the sixteen child hashes the verified root node carried.
#[derive(Debug)]
pub struct DetachedRoot {
    kind: SHAMapKind,
    root_hash: [u8; 32],
    child_hashes: [[u8; 32]; BRANCH_FACTOR],
}

/// One root child after [`SHAMap::detach_for_sync`].
#[derive(Debug)]
pub enum DetachedBranch {
    /// Empty, or shared from the base map. Needs no owner and no peer.
    Settled(SealedBranch),
    /// Differs from the base map. Needs exactly one owner.
    Owned(SyncShard),
}

/// A syncing map split into its root commitment and its sixteen children.
#[derive(Debug)]
pub struct DetachedSync {
    /// The root commitment.
    pub root: DetachedRoot,
    /// Sixteen entries, in branch order.
    pub branches: Vec<DetachedBranch>,
}

impl DetachedRoot {
    /// Kind of the map.
    #[must_use]
    pub const fn kind(&self) -> SHAMapKind {
        self.kind
    }

    /// The root hash this map must have. It does not change while detached.
    #[must_use]
    pub const fn root_hash(&self) -> [u8; 32] {
        self.root_hash
    }

    /// Hash the verified root holds for child `branch`. All zero for an empty branch.
    #[must_use]
    pub fn child_hash(&self, branch: u8) -> [u8; 32] {
        self.child_hashes
            .get(branch as usize)
            .copied()
            .unwrap_or([0u8; 32])
    }

    /// Checks a root node that arrived again against the commitment. Nothing is replaced.
    ///
    /// # Errors
    ///
    /// Returns [`SHAMapError::HashMismatch`] if the node is not the committed root.
    pub fn check_root_wire(&self, wire_bytes: &[u8]) -> Result<(), SHAMapError> {
        let decoded = DecodedNode::from_wire_bytes(wire_bytes)?;
        let actual = decoded.hash();
        if !matches!(decoded, DecodedNode::Inner { .. }) || actual != self.root_hash {
            return Err(SHAMapError::HashMismatch {
                expected: self.root_hash,
                actual,
            });
        }
        Ok(())
    }

    /// Builds the map from sixteen sealed branches.
    ///
    /// The new root has no cached hash. Its hash is computed here from the
    /// attached branches and must be the commitment; its completeness is read
    /// from the attached branches, not passed in.
    ///
    /// # Errors
    ///
    /// Returns an error if a branch is missing or repeated, if a branch hash
    /// is not the hash the verified root held for it, or if the rebuilt root
    /// does not hash to the commitment.
    pub fn attach(self, branches: Vec<SealedBranch>) -> Result<SHAMap, SHAMapError> {
        self.attach_inner(branches, false)
    }

    /// Like [`Self::attach`], but allows `BranchSlot::Unloaded` subtrees that were
    /// verified against an [`ExternalBase`] (e.g. Bonneville `FlatState`).
    pub fn attach_allow_pruned(self, branches: Vec<SealedBranch>) -> Result<SHAMap, SHAMapError> {
        self.attach_inner(branches, true)
    }

    fn attach_inner(
        self,
        branches: Vec<SealedBranch>,
        allow_pruned: bool,
    ) -> Result<SHAMap, SHAMapError> {
        if branches.len() != BRANCH_FACTOR {
            return Err(SHAMapError::InvalidState(
                "attach requires sixteen sealed branches",
            ));
        }
        let mut root = InnerNode::new();
        let mut seen = [false; BRANCH_FACTOR];
        for sealed in branches {
            let idx = sealed.branch as usize;
            if idx >= BRANCH_FACTOR || seen[idx] {
                return Err(SHAMapError::InvalidState(
                    "attach requires each branch exactly once",
                ));
            }
            seen[idx] = true;
            let expected = self.child_hashes[idx];
            let actual = sealed.slot.hash();
            if sealed.hash != expected || actual != expected {
                return Err(SHAMapError::HashMismatch { expected, actual });
            }
            root.branches[idx] = sealed.slot;
        }
        root.refresh_has_unloaded();
        if !allow_pruned && root.has_unloaded {
            return Err(SHAMapError::InvalidState(
                "attached branches are not complete",
            ));
        }
        let actual = root.hash();
        if actual != self.root_hash {
            return Err(SHAMapError::HashMismatch {
                expected: self.root_hash,
                actual,
            });
        }
        Ok(SHAMap {
            kind: self.kind,
            root: Arc::new(root),
            state: SHAMapState::Immutable,
            expected_root_hash: Some(self.root_hash),
            root_loaded: true,
        })
    }
}

impl SHAMap {
    /// Splits a syncing map into its root commitment and its sixteen children.
    ///
    /// The map is consumed, so nothing can write the root while the children
    /// are out. The commitment is the root hash the map was created to expect;
    /// the installed root node is hashed again here from its children and must
    /// match it.
    ///
    /// `base` is a complete local map of the same kind. A child whose hash the
    /// base holds at the same branch is shared from it and comes back settled.
    /// Every other non-empty child, loaded or not, comes back as a
    /// [`SyncShard`] that keeps a reference to the base's child at its branch
    /// for sharing deeper subtrees.
    ///
    /// # Errors
    ///
    /// Returns an error if the map has no expected root hash, if its root has
    /// not been installed, or if the installed root does not hash to it.
    pub fn detach_for_sync(self, base: Option<&SHAMap>) -> Result<DetachedSync, SHAMapError> {
        let kind = self.kind;
        let Some(root_hash) = self.expected_root_hash else {
            return Err(SHAMapError::InvalidState(
                "detach requires a map created for a known root hash",
            ));
        };
        if self.is_immutable() {
            return Err(SHAMapError::Immutable);
        }
        if root_hash != [0u8; 32] && !self.root_loaded {
            return Err(SHAMapError::InvalidState(
                "detach requires the root to be installed",
            ));
        }
        let slots = match Arc::try_unwrap(self.root) {
            Ok(node) => node.branches,
            Err(shared) => shared.branches.clone(),
        };
        let child_hashes: [[u8; 32]; BRANCH_FACTOR] = std::array::from_fn(|i| slots[i].hash());
        let actual = compute_inner_hash(&child_hashes);
        if actual != root_hash {
            return Err(SHAMapError::HashMismatch {
                expected: root_hash,
                actual,
            });
        }
        let base = base.filter(|b| b.kind == kind && !b.is_syncing() && !b.root.has_unloaded);

        let mut branches = Vec::with_capacity(BRANCH_FACTOR);
        for (idx, slot) in slots.into_iter().enumerate() {
            let branch = idx as u8;
            let hash = child_hashes[idx];
            let base_slot = base.map(|b| &b.root.branches[idx]);
            if slot.is_empty() {
                branches.push(DetachedBranch::Settled(SealedBranch { branch, hash, slot }));
                continue;
            }
            if let Some(shared) = graftable(base_slot, &hash) {
                branches.push(DetachedBranch::Settled(SealedBranch {
                    branch,
                    hash,
                    slot: shared,
                }));
                continue;
            }
            branches.push(DetachedBranch::Owned(SyncShard {
                kind,
                branch,
                expected: hash,
                slot,
                base: base_slot
                    .filter(|b| matches!(b, BranchSlot::Inner(_)))
                    .cloned(),
                external_base: None,
                local_misses: HashSet::new(),
                failed: false,
            }));
        }
        Ok(DetachedSync {
            root: DetachedRoot {
                kind,
                root_hash,
                child_hashes,
            },
            branches,
        })
    }

    /// Hashes the whole tree again from its leaves' stored hashes and returns
    /// the root hash that comes out. No cached inner hash is used.
    ///
    /// # Errors
    ///
    /// Returns [`SHAMapError::MissingNode`] if a node is unloaded, and an
    /// error if a cached inner hash disagrees with its children or a leaf is
    /// of the wrong kind or in the wrong position.
    pub fn verify_deep(&self) -> Result<[u8; 32], SHAMapError> {
        self.ensure_root_loaded()?;
        let root_id = SHAMapNodeID::root();
        let mut child_hashes = [[0u8; 32]; BRANCH_FACTOR];
        for (branch, slot) in self.root.branches.iter().enumerate() {
            let id = root_id.child(branch as u8)?;
            child_hashes[branch] =
                verify_slot(slot, &id, None, None, self.kind).map_err(|e| match e {
                    Unverified::Incomplete(hash) => SHAMapError::MissingNode { hash },
                    Unverified::Corrupt(e) => e,
                })?;
        }
        Ok(compute_inner_hash(&child_hashes))
    }
}
