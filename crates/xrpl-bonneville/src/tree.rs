//! Tree algorithms over the [`Arena`]: canonical-shape batched updates, the
//! streaming bulk builder, rehashing, lookups, successor search and wire encoding.
//!
//! Shape rule (identical to `rippled`'s `SHAMap`): an inner node exists at a
//! nibble prefix if and only if at least two keys share that prefix; the root
//! always exists (possibly empty). A leaf therefore sits at the shallowest depth
//! at which it is the only key with its prefix. `rippled` reaches this shape
//! incrementally (`addGiveItem` pushes two colliding leaves down until they
//! diverge, `delItem` pulls a lone leaf back up through `onlyBelow`); here it is
//! derived structurally for a whole sorted batch, which gives the same tree.

use rayon::prelude::*;

use crate::arena::{Arena, Slot, NIL};
use crate::log::Loc;
use crate::util::{common_nibbles, mask_key, nibble, set_nibble};
use crate::{Hash, Key};

/// Levels smaller than this are hashed on the calling thread.
///
/// Each 516-byte `MIN\0` inner-node hash takes ~1.2–2.0 µs (including scattered
/// child-hash loads from the arena), while rayon's fork-join overhead is ~5–10 µs.
/// Setting the threshold to 32 parallelizes depths 2..8 on typical 50–100 tx Mainnet
/// ledgers (where each level has 60–350 dirty nodes) while keeping depth 0 (root) and
/// depth 1 (<=16 nodes) on the calling thread without fork-join overhead.
const PAR_HASH_MIN: usize = 32;
/// Minimum work items per rayon task during inner-node rehashing.
const PAR_HASH_MIN_LEN: usize = 8;
/// Upper bound on nodes hashed per parallel batch (bounds the temporary hash buffer).
const PAR_HASH_BATCH: usize = 1 << 18;

/// One change to apply, already located in the log.
#[derive(Clone, Debug)]
pub(crate) struct LeafOp {
    pub key: Key,
    /// `Some((leaf hash, record location))` to set the key, `None` to delete it.
    pub new: Option<(Hash, Loc)>,
    /// The leaf the walk towards `key` ends on in the tree being modified, with
    /// that leaf's key (read from the log). `None` when the walk ends on an
    /// empty branch.
    pub hit: Option<(u32, Key)>,
}

/// Everything a batched update produced.
#[derive(Debug)]
pub(crate) struct UpdateOut {
    /// New root (`NIL` for an empty tree).
    pub root: u32,
    pub created_inner: Vec<u32>,
    pub created_leaf: Vec<u32>,
    /// Nodes of the old version that the new version no longer references.
    pub garbage_inner: Vec<u32>,
    pub garbage_leaf: Vec<u32>,
    /// Newly created inner nodes by depth, awaiting their hash.
    dirty: [Vec<u32>; 64],
    /// Deepest depth that received at least one dirty inner node.
    max_dirty_depth: usize,
}

impl UpdateOut {
    fn with_capacity(ops_len: usize) -> Self {
        Self {
            root: NIL,
            created_inner: Vec::with_capacity(ops_len.saturating_mul(4)),
            created_leaf: Vec::with_capacity(ops_len),
            garbage_inner: Vec::with_capacity(ops_len.saturating_mul(4)),
            garbage_leaf: Vec::with_capacity(ops_len),
            dirty: std::array::from_fn(|_| Vec::new()),
            max_dirty_depth: 0,
        }
    }

    pub(crate) fn counts(&self, prev_objects: u64, prev_inner: u64) -> (u64, u64) {
        (
            prev_objects + self.created_leaf.len() as u64 - self.garbage_leaf.len() as u64,
            prev_inner + self.created_inner.len() as u64 - self.garbage_inner.len() as u64,
        )
    }
}

impl Arena {
    // ---- lookups ------------------------------------------------------------

    /// The leaf the walk from `root` towards `key` ends on, if any. The leaf's
    /// own key may differ from `key` beyond the walked prefix.
    #[inline]
    pub(crate) fn find_leaf(&self, root: u32, key: &Key) -> Option<u32> {
        if root == NIL {
            return None;
        }
        let mut node = root;
        let mut depth = 0usize;
        loop {
            match self.inner(node).branch(nibble(key, depth)) {
                Slot::Empty => return None,
                Slot::Leaf(l) => return Some(l),
                Slot::Inner(n) => {
                    node = n;
                    depth += 1;
                }
            }
        }
    }

    /// The node sitting exactly at position (`depth`, `path`), like `rippled`'s
    /// `getNodeFat` walk: `Slot::Empty` when no node has that exact id.
    pub(crate) fn node_at(&self, root: u32, depth: usize, path: &Key) -> Slot {
        if root == NIL {
            return Slot::Empty;
        }
        let mut cur = Slot::Inner(root);
        for d in 0..depth {
            match cur {
                Slot::Inner(n) => cur = self.inner(n).branch(nibble(path, d)),
                _ => return Slot::Empty,
            }
        }
        cur
    }

    /// First (smallest-key) leaf below `slot`.
    fn first_leaf(&self, mut slot: Slot, prefix: &mut Key, mut depth: usize) -> (u32, usize) {
        loop {
            match slot {
                Slot::Leaf(l) => return (l, depth),
                Slot::Inner(n) => {
                    let view = self.inner(n);
                    let b = view.mask().trailing_zeros() as usize;
                    set_nibble(prefix, depth, b);
                    depth += 1;
                    slot = view.branch(b);
                }
                Slot::Empty => unreachable!("inner nodes always have a child"),
            }
        }
    }

    /// `rippled` `SHAMap::upper_bound` + `ReadView::succ`: the smallest key
    /// strictly greater than `key` and, if `limit` is given, strictly less than
    /// `limit`. `read_key` fetches a leaf's key from the log.
    pub(crate) fn succ<E>(
        &self,
        root: u32,
        key: &Key,
        limit: Option<&Key>,
        mut read_key: impl FnMut(u32) -> Result<Key, E>,
    ) -> Result<Option<Key>, E> {
        if root == NIL {
            return Ok(None);
        }
        let below_limit = |k: Key| match limit {
            Some(l) if k >= *l => None,
            _ => Some(k),
        };
        // Walk towards `key`, remembering the inner nodes passed.
        let mut stack = [NIL; 64];
        let mut sp = 0usize;
        let mut node = root;
        loop {
            stack[sp] = node;
            sp += 1;
            match self.inner(node).branch(nibble(key, sp - 1)) {
                Slot::Empty => break,
                Slot::Leaf(l) => {
                    let k = read_key(l)?;
                    if k > *key {
                        return Ok(below_limit(k));
                    }
                    break;
                }
                Slot::Inner(n) => node = n,
            }
        }
        // Climb: at each node look for an occupied branch to the right of the one taken.
        while sp > 0 {
            sp -= 1;
            let depth = sp;
            let view = self.inner(stack[sp]);
            let taken = nibble(key, depth) as u32;
            let higher = u32::from(view.mask()) & !((1u32 << (taken + 1)) - 1);
            if higher == 0 {
                continue;
            }
            let b = higher.trailing_zeros() as usize;
            let mut prefix = mask_key(depth, key);
            set_nibble(&mut prefix, depth, b);
            let (leaf, leaf_depth) = self.first_leaf(view.branch(b), &mut prefix, depth + 1);
            // Every key below this position starts with `prefix`; if the limit's
            // own prefix is smaller, the answer is "none" without touching the log.
            if let Some(l) = limit {
                if mask_key(leaf_depth, l) < prefix {
                    return Ok(None);
                }
            }
            return Ok(below_limit(read_key(leaf)?));
        }
        Ok(None)
    }

    /// `rippled` wire encoding of inner node `n` (`TMLedgerNode.nodedata`):
    /// compressed (`hash || branch` per child, type 3) below 12 children,
    /// otherwise full (16 hashes, type 2).
    pub(crate) fn inner_wire(&self, n: u32) -> Vec<u8> {
        let view = self.inner(n);
        let mask = view.mask();
        let count = mask.count_ones() as usize;
        if count < xrpl_shamap::FULL_INNER_WIRE_THRESHOLD {
            let leaf_mask = view.leaf_mask();
            let mut out = Vec::with_capacity(count * 33 + 1);
            let mut bits = mask;
            let mut i = 0;
            while bits != 0 {
                let b = bits.trailing_zeros() as u8;
                let bit = 1u16 << b;
                let c = view.child(i);
                i += 1;
                let h = if leaf_mask & bit != 0 {
                    self.leaf_hash(c)
                } else {
                    self.inner(c).hash()
                };
                out.extend_from_slice(&h);
                out.push(b);
                bits &= bits - 1;
            }
            out.push(xrpl_shamap::WIRE_TYPE_COMPRESSED_INNER);
            out
        } else {
            let hashes = self.child_hashes(n);
            let mut out = Vec::with_capacity(16 * 32 + 1);
            for h in &hashes {
                out.extend_from_slice(h);
            }
            out.push(xrpl_shamap::WIRE_TYPE_INNER);
            out
        }
    }

    // ---- batched update -----------------------------------------------------

    /// Applies `ops` (sorted by key, unique) to the tree rooted at `root`,
    /// producing a new path-copied version. The old version is left untouched.
    /// Inner hashes of the new nodes are computed before returning.
    pub(crate) fn apply(&mut self, root: u32, ops: &[LeafOp]) -> UpdateOut {
        debug_assert!(ops.windows(2).all(|w| w[0].key < w[1].key));
        let mut out = UpdateOut::with_capacity(ops.len());
        let existing = if root == NIL {
            Slot::Empty
        } else {
            Slot::Inner(root)
        };
        out.root = match self.update_inner(existing, 0, ops, &mut out) {
            Slot::Inner(n) => n,
            Slot::Empty => NIL,
            Slot::Leaf(_) => unreachable!("the root is never a leaf"),
        };
        if !out.created_inner.is_empty() {
            let max_depth = out.max_dirty_depth;
            let dirty = std::mem::replace(&mut out.dirty, std::array::from_fn(|_| Vec::new()));
            self.rehash(&dirty[..=max_depth]);
        }
        out
    }

    /// Undoes an [`Arena::apply`] whose result will not be published.
    pub(crate) fn rollback(&mut self, out: &UpdateOut) {
        for &n in &out.created_inner {
            self.free_inner(n);
        }
        for &l in &out.created_leaf {
            self.free_leaf(l);
        }
    }

    /// Updates the inner node (or empty root) at `depth` with `ops`, all of which
    /// share the node's prefix.
    fn update_inner(
        &mut self,
        existing: Slot,
        depth: usize,
        ops: &[LeafOp],
        out: &mut UpdateOut,
    ) -> Slot {
        let mut slots = match existing {
            Slot::Inner(n) => self.inner(n).expand(),
            _ => [Slot::Empty; 16],
        };
        let mut changed = false;
        let mut i = 0;
        while i < ops.len() {
            let b = nibble(&ops[i].key, depth);
            let mut j = i + 1;
            while j < ops.len() && nibble(&ops[j].key, depth) == b {
                j += 1;
            }
            let group = &ops[i..j];
            let new = match slots[b] {
                Slot::Inner(_) => self.update_inner(slots[b], depth + 1, group, out),
                Slot::Empty => self.update_leafy(None, depth + 1, group, out),
                Slot::Leaf(l) => self.update_leafy(Some(l), depth + 1, group, out),
            };
            if new != slots[b] {
                slots[b] = new;
                changed = true;
            }
            i = j;
        }
        if !changed {
            return existing;
        }
        if let Slot::Inner(n) = existing {
            out.garbage_inner.push(n);
        }
        self.finish_inner(&slots, depth, out)
    }

    /// Updates a position that currently holds a single leaf (or nothing).
    fn update_leafy(
        &mut self,
        existing: Option<u32>,
        depth: usize,
        ops: &[LeafOp],
        out: &mut UpdateOut,
    ) -> Slot {
        // Zero-allocation fast path for the overwhelmingly common single-op branch.
        if let [op] = ops {
            return match existing {
                None => match &op.new {
                    Some((hash, loc)) => {
                        let l = self.alloc_leaf(hash, *loc);
                        out.created_leaf.push(l);
                        Slot::Leaf(l)
                    }
                    None => Slot::Empty,
                },
                Some(el) => {
                    let (hit, ek) = op
                        .hit
                        .expect("op reaching a leaf carries the leaf's key");
                    debug_assert_eq!(hit, el, "op was resolved against a different leaf");
                    if ek == op.key {
                        out.garbage_leaf.push(el);
                        match &op.new {
                            Some((hash, loc)) => {
                                let l = self.alloc_leaf(hash, *loc);
                                out.created_leaf.push(l);
                                Slot::Leaf(l)
                            }
                            None => Slot::Empty,
                        }
                    } else {
                        match &op.new {
                            None => Slot::Leaf(el),
                            Some((hash, loc)) => {
                                let l = self.alloc_leaf(hash, *loc);
                                out.created_leaf.push(l);
                                let pair = if ek < op.key {
                                    [(ek, el), (op.key, l)]
                                } else {
                                    [(op.key, l), (ek, el)]
                                };
                                self.build(depth, &pair, out)
                            }
                        }
                    }
                }
            };
        }

        let mut entries: Vec<(Key, u32)> = Vec::with_capacity(ops.len() + 1);
        let existing = existing.map(|l| {
            let (hit, key) = ops[0]
                .hit
                .expect("op reaching a leaf carries the leaf's key");
            debug_assert_eq!(hit, l, "op was resolved against a different leaf");
            (key, l)
        });
        let mut existing_pending = existing;
        for op in ops {
            if let Some((ek, el)) = existing_pending {
                if ek < op.key {
                    entries.push((ek, el));
                    existing_pending = None;
                } else if ek == op.key {
                    // Replaced or deleted: the old leaf entry leaves this version.
                    out.garbage_leaf.push(el);
                    existing_pending = None;
                }
            }
            if let Some((hash, loc)) = &op.new {
                let l = self.alloc_leaf(hash, *loc);
                out.created_leaf.push(l);
                entries.push((op.key, l));
            }
        }
        if let Some(e) = existing_pending {
            entries.push(e);
        }
        self.build(depth, &entries, out)
    }

    /// Builds the canonical subtree for `entries` (sorted, sharing `depth` nibbles).
    fn build(&mut self, depth: usize, entries: &[(Key, u32)], out: &mut UpdateOut) -> Slot {
        match entries {
            [] => Slot::Empty,
            [(_, l)] => Slot::Leaf(*l),
            _ => {
                assert!(depth < 64, "distinct keys must diverge within 64 nibbles");
                let mut slots = [Slot::Empty; 16];
                let mut i = 0;
                while i < entries.len() {
                    let b = nibble(&entries[i].0, depth);
                    let mut j = i + 1;
                    while j < entries.len() && nibble(&entries[j].0, depth) == b {
                        j += 1;
                    }
                    slots[b] = self.build(depth + 1, &entries[i..j], out);
                    i = j;
                }
                self.finish_inner(&slots, depth, out)
            }
        }
    }

    /// Turns sixteen child slots into the canonical occupant of a position:
    /// nothing, a pulled-up lone leaf, or a new inner node. The root (`depth 0`)
    /// is never collapsed into a leaf.
    fn finish_inner(&mut self, slots: &[Slot; 16], depth: usize, out: &mut UpdateOut) -> Slot {
        let mut count = 0;
        let mut only = Slot::Empty;
        for s in slots {
            if *s != Slot::Empty {
                count += 1;
                only = *s;
            }
        }
        if count == 0 {
            return Slot::Empty;
        }
        if count == 1 && depth > 0 {
            if let Slot::Leaf(_) = only {
                return only;
            }
        }
        let n = self.alloc_inner(slots);
        out.created_inner.push(n);
        out.dirty[depth].push(n);
        if depth > out.max_dirty_depth {
            out.max_dirty_depth = depth;
        }
        Slot::Inner(n)
    }

    /// Computes the hashes of freshly created inner nodes, deepest level first,
    /// in parallel for levels with at least [`PAR_HASH_MIN`] nodes.
    pub(crate) fn rehash(&mut self, dirty: &[Vec<u32>]) {
        let mut hashes: Vec<Hash> = Vec::new();
        for level in dirty.iter().rev() {
            if level.is_empty() {
                continue;
            }
            for batch in level.chunks(PAR_HASH_BATCH) {
                if batch.len() < PAR_HASH_MIN {
                    for &n in batch {
                        let h = self.compute_inner_hash(n);
                        self.set_inner_hash(n, &h);
                    }
                } else {
                    let arena: &Arena = self;
                    batch
                        .par_iter()
                        .with_min_len(PAR_HASH_MIN_LEN)
                        .map(|&n| arena.compute_inner_hash(n))
                        .collect_into_vec(&mut hashes);
                    for (&n, h) in batch.iter().zip(&hashes) {
                        self.set_inner_hash(n, h);
                    }
                }
            }
        }
    }
}

/// Root and node counts of a bulk-built tree.
pub(crate) struct Built {
    /// Root inner node (`NIL` for an empty tree).
    pub root: u32,
    pub leaves: u64,
    pub inner: u64,
}

/// Streaming bottom-up builder for strictly ascending keys.
///
/// Keeps one open frame per depth along the path of the most recent key, so
/// memory is `O(depth)` regardless of how many keys are loaded. Inner hashes are
/// filled in by [`BulkBuilder::finish`].
pub(crate) struct BulkBuilder {
    stack: Vec<[Slot; 16]>,
    pending: Option<(Key, u32)>,
    /// Nibbles the pending key shares with its predecessor.
    lcp_prev: usize,
    dirty: Vec<Vec<u32>>,
    leaves: u64,
    inner: u64,
}

impl BulkBuilder {
    pub(crate) fn new() -> Self {
        Self {
            stack: vec![[Slot::Empty; 16]],
            pending: None,
            lcp_prev: 0,
            dirty: vec![Vec::new(); 64],
            leaves: 0,
            inner: 0,
        }
    }

    /// Last key pushed.
    pub(crate) fn last_key(&self) -> Option<&Key> {
        self.pending.as_ref().map(|(k, _)| k)
    }

    /// Adds the next key (must be strictly greater than the previous one).
    pub(crate) fn push(&mut self, arena: &mut Arena, key: Key, leaf: u32) {
        self.leaves += 1;
        let Some((prev_key, prev_leaf)) = self.pending.replace((key, leaf)) else {
            self.lcp_prev = 0;
            return;
        };
        let lcp = common_nibbles(&prev_key, &key);
        assert!(
            lcp < 64 && prev_key < key,
            "bulk input must be strictly ascending"
        );
        self.place(arena, &prev_key, prev_leaf, lcp);
        self.lcp_prev = lcp;
    }

    /// Places the previous key's leaf, given it shares `lcp_next` nibbles with its
    /// successor, then closes every frame deeper than `lcp_next`.
    fn place(&mut self, arena: &mut Arena, key: &Key, leaf: u32, lcp_next: usize) {
        let depth = self.lcp_prev.max(lcp_next);
        while self.stack.len() <= depth {
            self.stack.push([Slot::Empty; 16]);
        }
        self.stack[depth][nibble(key, depth)] = Slot::Leaf(leaf);
        while self.stack.len() - 1 > lcp_next {
            let frame = self.stack.pop().expect("non-empty stack");
            let d = self.stack.len();
            let n = arena.alloc_inner(&frame);
            self.dirty[d].push(n);
            self.inner += 1;
            self.stack[d - 1][nibble(key, d - 1)] = Slot::Inner(n);
        }
    }

    /// Finishes the tree and hashes every inner node.
    pub(crate) fn finish(mut self, arena: &mut Arena) -> Built {
        if let Some((key, leaf)) = self.pending.take() {
            self.place(arena, &key, leaf, 0);
        }
        debug_assert_eq!(self.stack.len(), 1);
        let root_frame = self.stack.pop().expect("root frame");
        let root = if root_frame.iter().all(|s| *s == Slot::Empty) {
            NIL
        } else {
            let n = arena.alloc_inner(&root_frame);
            self.dirty[0].push(n);
            self.inner += 1;
            n
        };
        arena.rehash(&self.dirty);
        Built {
            root,
            leaves: self.leaves,
            inner: self.inner,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_shamap::{SHAMap, SHAMapKind};

    fn key(bytes: &[u8]) -> Key {
        let mut k = [0u8; 32];
        k[..bytes.len()].copy_from_slice(bytes);
        k
    }

    fn leaf_hash(k: &Key, v: &[u8]) -> Hash {
        xrpl_shamap::compute_leaf_hash(SHAMapKind::State, k, v)
    }

    /// Applies puts/deletes one batch at a time with a RAM-only key table standing
    /// in for the log.
    struct Mini {
        arena: Arena,
        root: u32,
        keys: std::collections::HashMap<u32, Key>,
        next_off: u64,
    }

    impl Mini {
        fn new() -> Self {
            Self {
                arena: Arena::new(),
                root: NIL,
                keys: Default::default(),
                next_off: 32,
            }
        }

        fn apply(&mut self, changes: &[(Key, Option<&[u8]>)]) {
            let mut sorted: Vec<_> = changes.to_vec();
            sorted.sort_by_key(|c| c.0);
            let ops: Vec<LeafOp> = sorted
                .iter()
                .map(|(k, v)| {
                    let hit = self
                        .arena
                        .find_leaf(self.root, k)
                        .map(|l| (l, self.keys[&l]));
                    let new = v.map(|v| {
                        self.next_off += 48;
                        (leaf_hash(k, v), Loc::new(1, self.next_off, 48))
                    });
                    LeafOp { key: *k, new, hit }
                })
                .collect();
            let out = self.arena.apply(self.root, &ops);
            // Map new leaves to their keys (creation order follows op order for puts).
            let mut created = out.created_leaf.iter();
            for op in &ops {
                if op.new.is_some() {
                    self.keys.insert(*created.next().unwrap(), op.key);
                }
            }
            for &n in &out.garbage_inner {
                self.arena.free_inner(n);
            }
            for &l in &out.garbage_leaf {
                self.keys.remove(&l);
                self.arena.free_leaf(l);
            }
            self.root = out.root;
        }

        fn root_hash(&self) -> Hash {
            if self.root == NIL {
                [0u8; 32]
            } else {
                self.arena.inner(self.root).hash()
            }
        }
    }

    #[test]
    fn matches_shamap_on_small_cases() {
        let a = key(&[0x12, 0x34, 0x56]);
        let b = key(&[0x12, 0x34, 0x57]); // shares 5 nibbles with a
        let c = key(&[0x12, 0x35]);
        let d = key(&[0xF0]);
        let v = b"0123456789ab".as_slice();

        let mut mini = Mini::new();
        let mut reference = SHAMap::new(SHAMapKind::State);
        assert_eq!(mini.root_hash(), [0u8; 32]);

        for k in [a, b, c, d] {
            mini.apply(&[(k, Some(v))]);
            reference.insert(k, v.to_vec()).unwrap();
            assert_eq!(mini.root_hash(), reference.root_hash());
        }
        // Update.
        mini.apply(&[(b, Some(b"another value"))]);
        reference.update(b, b"another value".to_vec()).unwrap();
        assert_eq!(mini.root_hash(), reference.root_hash());
        // Delete one of the deep pair: the survivor must be pulled up.
        mini.apply(&[(a, None)]);
        assert!(reference.delete(&a));
        assert_eq!(mini.root_hash(), reference.root_hash());
        // Delete a missing key: no-op.
        mini.apply(&[(key(&[0x12, 0x34, 0x58]), None)]);
        assert_eq!(mini.root_hash(), reference.root_hash());
        // Delete down to one and zero keys.
        mini.apply(&[(b, None), (c, None)]);
        reference.delete(&b);
        reference.delete(&c);
        assert_eq!(mini.root_hash(), reference.root_hash());
        mini.apply(&[(d, None)]);
        reference.delete(&d);
        assert_eq!(mini.root_hash(), [0u8; 32]);
        assert_eq!(reference.root_hash(), [0u8; 32]);
        assert_eq!(mini.arena.leaves.live(), 0);
        assert_eq!(mini.arena.live_inner(), 0);
    }

    #[test]
    fn bulk_builder_matches_shamap() {
        let mut keys = vec![
            key(&[0x00]),
            key(&[0x00, 0x00, 0x01]),
            key(&[0x12, 0x34, 0x56]),
            key(&[0x12, 0x34, 0x57]),
            key(&[0x12, 0x35]),
            key(&[0xF0]),
            [0xFFu8; 32],
        ];
        let mut last = [0xFFu8; 32];
        last[31] = 0xFE;
        keys.push(last);
        keys.sort();
        for n in 0..=keys.len() {
            let mut arena = Arena::new();
            let mut builder = BulkBuilder::new();
            let mut reference = SHAMap::new(SHAMapKind::State);
            for (i, k) in keys[..n].iter().enumerate() {
                let v = format!("value number {i:04}");
                let l = arena.alloc_leaf(
                    &leaf_hash(k, v.as_bytes()),
                    Loc::new(1, 32 + 64 * i as u64, 64),
                );
                builder.push(&mut arena, *k, l);
                reference.insert(*k, v.into_bytes()).unwrap();
            }
            let built = builder.finish(&mut arena);
            let got = if built.root == NIL {
                [0u8; 32]
            } else {
                arena.inner(built.root).hash()
            };
            assert_eq!(got, reference.root_hash(), "n = {n}");
            assert_eq!(arena.live_inner(), built.inner);
            assert_eq!(built.leaves, n as u64);
        }
    }
}
