//! Compact node arena for the in-RAM SHAMap-shaped hash tree.
//!
//! Nodes are not individually heap allocated. Every node lives in a chunked byte
//! slab and is named by a 32-bit reference, so a leaf costs 40 bytes and an inner
//! node `36 + 4 * children` bytes:
//!
//! ```text
//! leaf  (40 B)      : hash[32] | loc u64 LE
//! inner (36 + 4n B) : hash[32] | mask u16 LE | leaf_mask u16 LE | n x child u32 LE
//! ```
//!
//! `mask` has one bit per occupied branch, `leaf_mask` marks which of those are
//! leaves; children are stored densely in branch order. There is one slab per
//! child count (`1..=16`) so no space is wasted on empty branches. Nodes are
//! immutable once hashed (path copying), which is what lets many ledger versions
//! share them. Freed entries are chained through an intrusive free list.

use std::sync::Arc;

use crate::log::Loc;
use crate::util::{le_u16, le_u32, le_u64, mask_key, nibble, set_nibble};
use crate::{Hash, Key};

/// "No node" reference.
pub(crate) const NIL: u32 = u32::MAX;

/// Bytes per leaf entry.
pub(crate) const LEAF_ENTRY: usize = 40;
/// Bytes of an inner node before its child array.
const INNER_HEADER: usize = 36;
/// Byte offset of the free marker word (zero = free) shared by leaf and inner layouts.
const MARK_OFF: usize = 32;

/// 1,024 leaves per chunk (~40 KiB) and 256 inner nodes per chunk (~9-25 KiB) keep
/// CoW `Arc::make_mut` copies small when `StateSnapshot` shares chunks with live commits.
const LEAF_CHUNK_SHIFT: u32 = 10;
const INNER_CHUNK_SHIFT: u32 = 8;
const CLASS_SHIFT: u32 = 28;
const INDEX_MASK: u32 = (1 << CLASS_SHIFT) - 1;

/// One child position of an inner node.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Slot {
    Empty,
    Leaf(u32),
    Inner(u32),
}

/// Fixed-size-entry slab stored in equally sized CoW chunks (no reallocation on growth).
pub(crate) struct Slab {
    entry: usize,
    shift: u32,
    max_len: u32,
    chunks: Vec<Arc<Vec<u8>>>,
    len: u32,
    free_head: u32,
    free_count: u32,
}

/// Immutable point-in-time view of a [`Slab`]'s chunk table.
#[derive(Clone)]
pub(crate) struct SlabSnapshot {
    entry: usize,
    shift: u32,
    len: u32,
    chunks: Arc<[Arc<Vec<u8>>]>,
}

impl SlabSnapshot {
    #[inline]
    fn chunk_entries(&self) -> usize {
        1usize << self.shift
    }

    #[inline]
    pub(crate) fn slot(&self, idx: u32) -> &[u8] {
        let chunk = &self.chunks[(idx >> self.shift) as usize];
        let off = (idx as usize & (self.chunk_entries() - 1)) * self.entry;
        &chunk[off..off + self.entry]
    }

    pub(crate) fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    /// Used bytes of chunk `i` (the last chunk may be partially used).
    pub(crate) fn used_chunk(&self, i: usize) -> &[u8] {
        let per = self.chunk_entries();
        let used = (self.len as usize).saturating_sub(i * per).min(per);
        &self.chunks[i][..used * self.entry]
    }
}

/// Serializable description of a slab (checkpoint metadata).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SlabMeta {
    pub entry: u32,
    pub len: u32,
    pub free_head: u32,
    pub free_count: u32,
}

impl Slab {
    fn new(entry: usize, shift: u32, max_len: u32) -> Self {
        Self {
            entry,
            shift,
            max_len,
            chunks: Vec::new(),
            len: 0,
            free_head: NIL,
            free_count: 0,
        }
    }

    #[inline]
    fn chunk_entries(&self) -> usize {
        1usize << self.shift
    }

    #[inline]
    fn chunk_bytes(&self) -> usize {
        self.entry << self.shift
    }

    #[inline]
    pub(crate) fn slot(&self, idx: u32) -> &[u8] {
        let chunk = &self.chunks[(idx >> self.shift) as usize];
        let off = (idx as usize & (self.chunk_entries() - 1)) * self.entry;
        &chunk[off..off + self.entry]
    }

    pub(crate) fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    /// Used bytes of chunk `i` (the last chunk may be partially used).
    pub(crate) fn used_chunk(&self, i: usize) -> &[u8] {
        let per = self.chunk_entries();
        let used = (self.len as usize).saturating_sub(i * per).min(per);
        &self.chunks[i][..used * self.entry]
    }

    #[inline]
    fn slot_mut(&mut self, idx: u32) -> &mut [u8] {
        let entries = self.chunk_entries();
        let entry = self.entry;
        let chunk = Arc::make_mut(&mut self.chunks[(idx >> self.shift) as usize]);
        let off = (idx as usize & (entries - 1)) * entry;
        &mut chunk[off..off + entry]
    }

    pub(crate) fn snapshot(&self) -> SlabSnapshot {
        SlabSnapshot {
            entry: self.entry,
            shift: self.shift,
            len: self.len,
            chunks: Arc::from(self.chunks.as_slice()),
        }
    }

    fn alloc(&mut self) -> u32 {
        if self.free_head != NIL {
            let idx = self.free_head;
            self.free_head = le_u32(&self.slot(idx)[..4]);
            self.free_count -= 1;
            return idx;
        }
        let idx = self.len;
        assert!(
            idx < self.max_len,
            "xrpl-bonneville arena slab full ({} entries of {} bytes)",
            self.max_len,
            self.entry
        );
        if (idx >> self.shift) as usize == self.chunks.len() {
            self.chunks.push(Arc::new(vec![0u8; self.chunk_bytes()]));
        }
        self.len += 1;
        idx
    }

    fn free(&mut self, idx: u32) {
        debug_assert!(!self.is_free(idx), "double free of arena entry {idx}");
        let head = self.free_head;
        let s = self.slot_mut(idx);
        s[..4].copy_from_slice(&head.to_le_bytes());
        s[MARK_OFF..MARK_OFF + 4].fill(0);
        self.free_head = idx;
        self.free_count += 1;
    }

    /// `true` if `idx` is on the free list (its marker word is zero).
    #[inline]
    pub(crate) fn is_free(&self, idx: u32) -> bool {
        le_u32(&self.slot(idx)[MARK_OFF..MARK_OFF + 4]) == 0
    }

    /// Entries handed out so far, including freed ones (high-water mark).
    pub(crate) fn len(&self) -> u32 {
        self.len
    }

    /// Entries currently in use.
    pub(crate) fn live(&self) -> u64 {
        u64::from(self.len - self.free_count)
    }

    /// Bytes of RAM held by this slab (whole chunks plus the chunk table).
    pub(crate) fn capacity_bytes(&self) -> u64 {
        (self.chunks.len() * self.chunk_bytes()
            + self.chunks.capacity() * std::mem::size_of::<Arc<Vec<u8>>>()) as u64
    }

    pub(crate) fn meta(&self) -> SlabMeta {
        SlabMeta {
            entry: self.entry as u32,
            len: self.len,
            free_head: self.free_head,
            free_count: self.free_count,
        }
    }

    fn used_in_chunk(&self, i: usize, len: u32) -> usize {
        let per = self.chunk_entries();
        let before = i * per;
        (len as usize).saturating_sub(before).min(per)
    }

    /// Rebuilds a slab from checkpoint metadata, pulling each chunk's used bytes
    /// from `fill` (which must fill the whole slice it is given).
    pub(crate) fn restore<E>(
        &mut self,
        meta: SlabMeta,
        mut fill: impl FnMut(&mut [u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        debug_assert_eq!(meta.entry as usize, self.entry);
        self.chunks.clear();
        self.len = meta.len;
        self.free_head = meta.free_head;
        self.free_count = meta.free_count;
        let per = self.chunk_entries();
        let n_chunks = (meta.len as usize).div_ceil(per);
        self.chunks.reserve_exact(n_chunks);
        for i in 0..n_chunks {
            let mut chunk = vec![0u8; self.chunk_bytes()];
            let used = self.used_in_chunk(i, meta.len) * self.entry;
            fill(&mut chunk[..used])?;
            self.chunks.push(Arc::new(chunk));
        }
        Ok(())
    }

    /// Verifies that the intrusive free list has exact length `self.free_count`,
    /// every index is `< self.len`, and every visited slot has its free marker word zero.
    pub(crate) fn validate_free_list(&self) -> bool {
        let mut cur = self.free_head;
        let mut count = 0u32;
        while cur != NIL {
            if cur >= self.len || count >= self.free_count || !self.is_free(cur) {
                return false;
            }
            cur = le_u32(&self.slot(cur)[..4]);
            count += 1;
        }
        count == self.free_count
    }

    fn clear(&mut self) {
        self.chunks = Vec::new();
        self.len = 0;
        self.free_head = NIL;
        self.free_count = 0;
    }
}

/// Read-only view of one inner node's bytes.
#[derive(Clone, Copy)]
pub(crate) struct InnerView<'a>(&'a [u8]);

impl InnerView<'_> {
    #[inline]
    pub(crate) fn hash(&self) -> Hash {
        self.0[..32].try_into().expect("32-byte hash")
    }

    #[inline]
    pub(crate) fn mask(&self) -> u16 {
        le_u16(&self.0[32..34])
    }

    #[inline]
    pub(crate) fn leaf_mask(&self) -> u16 {
        le_u16(&self.0[34..36])
    }

    /// The `i`-th occupied child (dense index, not branch number).
    #[inline]
    pub(crate) fn child(&self, i: usize) -> u32 {
        let o = INNER_HEADER + 4 * i;
        le_u32(&self.0[o..o + 4])
    }

    /// The child on `branch` (`0..16`).
    #[inline]
    pub(crate) fn branch(&self, branch: usize) -> Slot {
        let mask = self.mask();
        let bit = 1u16 << branch;
        if mask & bit == 0 {
            return Slot::Empty;
        }
        let c = self.child((mask & (bit - 1)).count_ones() as usize);
        if self.leaf_mask() & bit != 0 {
            Slot::Leaf(c)
        } else {
            Slot::Inner(c)
        }
    }

    /// All sixteen branches.
    pub(crate) fn expand(&self) -> [Slot; 16] {
        let mut out = [Slot::Empty; 16];
        let mask = self.mask();
        let leaf_mask = self.leaf_mask();
        let mut i = 0;
        for (b, slot) in out.iter_mut().enumerate() {
            let bit = 1u16 << b;
            if mask & bit != 0 {
                let c = self.child(i);
                i += 1;
                *slot = if leaf_mask & bit != 0 {
                    Slot::Leaf(c)
                } else {
                    Slot::Inner(c)
                };
            }
        }
        out
    }
}

/// Immutable point-in-time view of an [`Arena`] for lock-free concurrent reads.
#[derive(Clone)]
pub(crate) struct ArenaSnapshot {
    pub(crate) leaves: SlabSnapshot,
    pub(crate) inner: [SlabSnapshot; 16],
}

impl ArenaSnapshot {
    #[inline]
    pub(crate) fn leaf_hash(&self, l: u32) -> Hash {
        self.leaves.slot(l)[..32].try_into().expect("32-byte hash")
    }

    #[inline]
    pub(crate) fn leaf_loc(&self, l: u32) -> Loc {
        Loc(le_u64(&self.leaves.slot(l)[32..40]))
    }

    #[inline]
    pub(crate) fn inner(&self, n: u32) -> InnerView<'_> {
        InnerView(self.inner[(n >> CLASS_SHIFT) as usize].slot(n & INDEX_MASK))
    }

    /// The sixteen child hashes of inner node `n` (zero for empty branches).
    pub(crate) fn child_hashes(&self, n: u32) -> [Hash; 16] {
        let view = self.inner(n);
        let mask = view.mask();
        let leaf_mask = view.leaf_mask();
        let mut out = [[0u8; 32]; 16];
        let mut i = 0;
        for (b, h) in out.iter_mut().enumerate() {
            let bit = 1u16 << b;
            if mask & bit != 0 {
                let c = view.child(i);
                i += 1;
                *h = if leaf_mask & bit != 0 {
                    self.leaf_hash(c)
                } else {
                    self.inner(c).hash()
                };
            }
        }
        out
    }

    /// `rippled` wire encoding of inner node `n` (`TMLedgerNode.nodedata`).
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
            if let Some(l) = limit {
                if mask_key(leaf_depth, l) < prefix {
                    return Ok(None);
                }
            }
            return Ok(below_limit(read_key(leaf)?));
        }
        Ok(None)
    }

    pub(crate) fn visit_leaves<E>(
        &self,
        root: u32,
        mut f: impl FnMut(u32) -> Result<(), E>,
    ) -> Result<(), E> {
        if root == NIL {
            return Ok(());
        }
        let mut stack = Vec::with_capacity(64);
        stack.push(Slot::Inner(root));
        while let Some(slot) = stack.pop() {
            match slot {
                Slot::Empty => {}
                Slot::Leaf(l) => f(l)?,
                Slot::Inner(n) => {
                    let view = self.inner(n);
                    let expanded = view.expand();
                    for b in (0..16).rev() {
                        if expanded[b] != Slot::Empty {
                            stack.push(expanded[b]);
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// All tree nodes of every retained ledger version.
pub(crate) struct Arena {
    pub(crate) leaves: Slab,
    pub(crate) inner: [Slab; 16],
}

impl Arena {
    pub(crate) fn new() -> Self {
        Self {
            leaves: Slab::new(LEAF_ENTRY, LEAF_CHUNK_SHIFT, NIL),
            inner: std::array::from_fn(|i| {
                Slab::new(INNER_HEADER + 4 * (i + 1), INNER_CHUNK_SHIFT, INDEX_MASK)
            }),
        }
    }

    pub(crate) fn snapshot(&self) -> ArenaSnapshot {
        ArenaSnapshot {
            leaves: self.leaves.snapshot(),
            inner: std::array::from_fn(|i| self.inner[i].snapshot()),
        }
    }

    pub(crate) fn clear(&mut self) {
        self.leaves.clear();
        for s in &mut self.inner {
            s.clear();
        }
    }

    // ---- leaves -----------------------------------------------------------

    #[inline]
    pub(crate) fn leaf_hash(&self, l: u32) -> Hash {
        self.leaves.slot(l)[..32].try_into().expect("32-byte hash")
    }

    #[inline]
    pub(crate) fn leaf_loc(&self, l: u32) -> Loc {
        Loc(le_u64(&self.leaves.slot(l)[32..40]))
    }

    pub(crate) fn alloc_leaf(&mut self, hash: &Hash, loc: Loc) -> u32 {
        debug_assert!(
            loc.0 as u32 != 0,
            "leaf location must have a non-zero marker"
        );
        let l = self.leaves.alloc();
        let s = self.leaves.slot_mut(l);
        s[..32].copy_from_slice(hash);
        s[32..40].copy_from_slice(&loc.0.to_le_bytes());
        l
    }

    pub(crate) fn set_leaf_loc(&mut self, l: u32, loc: Loc) {
        self.leaves.slot_mut(l)[32..40].copy_from_slice(&loc.0.to_le_bytes());
    }

    pub(crate) fn free_leaf(&mut self, l: u32) {
        self.leaves.free(l);
    }

    // ---- inner nodes ------------------------------------------------------

    #[inline]
    pub(crate) fn inner(&self, n: u32) -> InnerView<'_> {
        InnerView(self.inner[(n >> CLASS_SHIFT) as usize].slot(n & INDEX_MASK))
    }

    /// Allocates an inner node with a zero (not yet computed) hash.
    pub(crate) fn alloc_inner(&mut self, slots: &[Slot; 16]) -> u32 {
        let mut mask = 0u16;
        let mut leaf_mask = 0u16;
        let mut children = [0u32; 16];
        let mut n = 0usize;
        for (b, slot) in slots.iter().enumerate() {
            match *slot {
                Slot::Empty => {}
                Slot::Leaf(c) => {
                    mask |= 1 << b;
                    leaf_mask |= 1 << b;
                    children[n] = c;
                    n += 1;
                }
                Slot::Inner(c) => {
                    mask |= 1 << b;
                    children[n] = c;
                    n += 1;
                }
            }
        }
        assert!(n >= 1, "inner node must have at least one child");
        let class = n - 1;
        let idx = self.inner[class].alloc();
        let s = self.inner[class].slot_mut(idx);
        s[..32].fill(0);
        s[32..34].copy_from_slice(&mask.to_le_bytes());
        s[34..36].copy_from_slice(&leaf_mask.to_le_bytes());
        for (i, c) in children[..n].iter().enumerate() {
            let o = INNER_HEADER + 4 * i;
            s[o..o + 4].copy_from_slice(&c.to_le_bytes());
        }
        ((class as u32) << CLASS_SHIFT) | idx
    }

    pub(crate) fn set_inner_hash(&mut self, n: u32, hash: &Hash) {
        self.inner[(n >> CLASS_SHIFT) as usize].slot_mut(n & INDEX_MASK)[..32]
            .copy_from_slice(hash);
    }

    pub(crate) fn free_inner(&mut self, n: u32) {
        self.inner[(n >> CLASS_SHIFT) as usize].free(n & INDEX_MASK);
    }

    /// The sixteen child hashes of inner node `n` (zero for empty branches).
    pub(crate) fn child_hashes(&self, n: u32) -> [Hash; 16] {
        let view = self.inner(n);
        let mask = view.mask();
        let leaf_mask = view.leaf_mask();
        let mut out = [[0u8; 32]; 16];
        let mut i = 0;
        for (b, h) in out.iter_mut().enumerate() {
            let bit = 1u16 << b;
            if mask & bit != 0 {
                let c = view.child(i);
                i += 1;
                *h = if leaf_mask & bit != 0 {
                    self.leaf_hash(c)
                } else {
                    self.inner(c).hash()
                };
            }
        }
        out
    }

    /// Recomputes the `MIN\0` hash of inner node `n` from its children.
    pub(crate) fn compute_inner_hash(&self, n: u32) -> Hash {
        xrpl_shamap::compute_inner_hash(&self.child_hashes(n))
    }

    /// Bytes of RAM held by all slabs.
    pub(crate) fn capacity_bytes(&self) -> u64 {
        self.leaves.capacity_bytes() + self.inner.iter().map(Slab::capacity_bytes).sum::<u64>()
    }

    /// Inner nodes currently allocated (across all retained versions).
    pub(crate) fn live_inner(&self) -> u64 {
        self.inner.iter().map(Slab::live).sum()
    }

    /// Visits every allocated inner node reference.
    pub(crate) fn for_each_inner(&self, mut f: impl FnMut(u32)) {
        for (class, slab) in self.inner.iter().enumerate() {
            for idx in 0..slab.len() {
                if !slab.is_free(idx) {
                    f(((class as u32) << CLASS_SHIFT) | idx);
                }
            }
        }
    }

    /// Visits every allocated leaf reference.
    pub(crate) fn for_each_leaf(&self, mut f: impl FnMut(u32)) {
        for idx in 0..self.leaves.len() {
            if !self.leaves.is_free(idx) {
                f(idx);
            }
        }
    }

    /// Returns `true` if `l` is within the leaf slab high-water mark and not on the free list.
    #[inline]
    pub(crate) fn is_valid_leaf_ref(&self, l: u32) -> bool {
        l < self.leaves.len() && !self.leaves.is_free(l)
    }

    /// Returns `true` if `n` encodes a valid inner slab class (`0..16`), an index within that
    /// slab's high-water mark, and is not on the free list.
    #[inline]
    pub(crate) fn is_valid_inner_ref(&self, n: u32) -> bool {
        let class = (n >> CLASS_SHIFT) as usize;
        let idx = n & INDEX_MASK;
        class < 16 && idx < self.inner[class].len() && !self.inner[class].is_free(idx)
    }

    /// Validates all live inner node masks and child references after restoring from a checkpoint.
    #[allow(dead_code)]
    pub(crate) fn validate_restored(&self) -> bool {
        if !self.leaves.validate_free_list() || !self.inner.iter().all(Slab::validate_free_list) {
            return false;
        }
        for (class, slab) in self.inner.iter().enumerate() {
            let expected_children = (class + 1) as u32;
            for idx in 0..slab.len() {
                if slab.is_free(idx) {
                    continue;
                }
                let n = ((class as u32) << CLASS_SHIFT) | idx;
                let view = self.inner(n);
                let mask = view.mask();
                let leaf_mask = view.leaf_mask();
                if mask.count_ones() != expected_children || (leaf_mask & !mask) != 0 {
                    return false;
                }
                for slot in view.expand() {
                    match slot {
                        Slot::Empty => {}
                        Slot::Leaf(c) if !self.is_valid_leaf_ref(c) => return false,
                        Slot::Inner(c) if !self.is_valid_inner_ref(c) => return false,
                        Slot::Leaf(_) | Slot::Inner(_) => {}
                    }
                }
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_alloc_free_reuse() {
        let mut a = Arena::new();
        let l1 = a.alloc_leaf(&[1u8; 32], Loc::new(1, 32, 48));
        let l2 = a.alloc_leaf(&[2u8; 32], Loc::new(1, 80, 52));
        assert_ne!(l1, l2);
        assert_eq!(a.leaf_hash(l1), [1u8; 32]);
        assert_eq!(a.leaf_loc(l2), Loc::new(1, 80, 52));
        assert_eq!(a.leaves.live(), 2);
        a.free_leaf(l1);
        assert!(a.leaves.is_free(l1));
        assert!(!a.is_valid_leaf_ref(l1));
        assert!(!a.leaves.is_free(l2));
        assert!(a.is_valid_leaf_ref(l2));
        assert_eq!(a.leaves.live(), 1);
        let l3 = a.alloc_leaf(&[3u8; 32], Loc::new(2, 32, 48));
        assert_eq!(l3, l1, "freed entry is reused");
        assert_eq!(a.leaf_hash(l3), [3u8; 32]);
        let mut seen = Vec::new();
        a.for_each_leaf(|l| seen.push(l));
        assert_eq!(seen.len(), 2);
    }

    #[test]
    fn inner_layout_roundtrip() {
        let mut a = Arena::new();
        let l = a.alloc_leaf(&[9u8; 32], Loc::new(1, 32, 48));
        let mut slots = [Slot::Empty; 16];
        slots[3] = Slot::Leaf(l);
        let child = a.alloc_inner(&slots);
        let mut top = [Slot::Empty; 16];
        top[0] = Slot::Inner(child);
        top[15] = Slot::Leaf(l);
        let n = a.alloc_inner(&top);
        let v = a.inner(n);
        assert_eq!(v.mask(), 0x8001);
        assert_eq!(v.leaf_mask(), 0x8000);
        assert_eq!(v.branch(0), Slot::Inner(child));
        assert_eq!(v.branch(15), Slot::Leaf(l));
        assert_eq!(v.branch(7), Slot::Empty);
        assert_eq!(v.expand(), top);
        let h = a.compute_inner_hash(child);
        a.set_inner_hash(child, &h);
        let hashes = a.child_hashes(n);
        assert_eq!(hashes[0], h);
        assert_eq!(hashes[15], [9u8; 32]);
        assert_eq!(hashes[1], [0u8; 32]);
        a.free_inner(child);
        assert!(!a.is_valid_inner_ref(child));
        assert!(a.is_valid_inner_ref(n));
        let mut count = 0;
        a.for_each_inner(|_| count += 1);
        assert_eq!(count, 1);
    }
}
