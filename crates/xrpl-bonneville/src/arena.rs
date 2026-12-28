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

use std::collections::HashMap;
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
pub(crate) const MARK_OFF: usize = 32;

/// 1,024 leaves per chunk (~40 KiB) and 256 inner nodes per chunk (~9-25 KiB) keep
/// CoW `Arc::make_mut` copies small when `StateSnapshot` shares chunks with live commits.
const LEAF_CHUNK_SHIFT: u32 = 10;
const INNER_CHUNK_SHIFT: u32 = 8;
/// Minimum free slots in a shared chunk before preferring to recycle it over
/// bump-allocating into the tail chunk. Batches CoW chunk copies by 32x-64x.
const LEAF_RECYCLE_MIN_FREE: usize = 64;
const INNER_RECYCLE_MIN_FREE: usize = 32;
/// 2-level chunk directory: 64 chunks per directory block cuts `Slab::snapshot()`
/// atomic refcount ops by 64x (~50,000 -> ~780 `Arc` clones per ledger close).
const DIR_SHIFT: usize = 6;
const DIR_LEN: usize = 1 << DIR_SHIFT;
const DIR_MASK: usize = DIR_LEN - 1;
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
///
/// Free slots are tracked out-of-band (`free_bits` + chunk-grouped `free_by_chunk`) so
/// freeing retired nodes never mutates shared CoW chunks, and allocations drain one chunk
/// at a time instead of triggering `Arc::make_mut` across hundreds of scattered chunks.
/// The intrusive on-disk free list (`free_head` + zero marker word) is materialized only
/// right before checkpointing so the on-disk checkpoint format stays 100% compatible.
pub(crate) struct Slab {
    entry: usize,
    shift: u32,
    max_len: u32,
    dir: Vec<Arc<Vec<Arc<Vec<u8>>>>>,
    chunk_count: usize,
    len: u32,
    free_head: u32,
    free_count: u32,
    free_bits: Vec<u64>,
    free_by_chunk: HashMap<u32, Vec<u32>>,
    ready_chunks: Vec<u32>,
    active_alloc_chunk: Option<u32>,
    free_list_dirty: bool,
    restore_valid: bool,
}

/// One chunk of a [`Slab`]: shared, copy-on-write slot buffers.
type SlabChunk = Arc<Vec<Arc<Vec<u8>>>>;

/// Immutable point-in-time view of a [`Slab`]'s 2-level chunk directory.
#[derive(Clone)]
pub(crate) struct SlabSnapshot {
    entry: usize,
    shift: u32,
    len: u32,
    chunk_count: usize,
    dir: Arc<[SlabChunk]>,
}

impl SlabSnapshot {
    #[inline]
    pub(crate) fn chunk_entries(&self) -> usize {
        1usize << self.shift
    }

    #[inline]
    pub(crate) fn len(&self) -> u32 {
        self.len
    }

    #[inline]
    pub(crate) fn shift(&self) -> u32 {
        self.shift
    }

    #[inline]
    pub(crate) fn entry(&self) -> usize {
        self.entry
    }

    #[inline]
    pub(crate) fn slot(&self, idx: u32) -> &[u8] {
        let c = (idx >> self.shift) as usize;
        let chunk = &self.dir[c >> DIR_SHIFT][c & DIR_MASK];
        let off = (idx as usize & (self.chunk_entries() - 1)) * self.entry;
        &chunk[off..off + self.entry]
    }

    pub(crate) fn chunk_count(&self) -> usize {
        self.chunk_count
    }

    /// Used bytes of chunk `i` (the last chunk may be partially used).
    pub(crate) fn used_chunk(&self, i: usize) -> &[u8] {
        let per = self.chunk_entries();
        let used = (self.len as usize).saturating_sub(i * per).min(per);
        &self.dir[i >> DIR_SHIFT][i & DIR_MASK][..used * self.entry]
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
            dir: Vec::new(),
            chunk_count: 0,
            len: 0,
            free_head: NIL,
            free_count: 0,
            free_bits: Vec::new(),
            free_by_chunk: HashMap::new(),
            ready_chunks: Vec::new(),
            active_alloc_chunk: None,
            free_list_dirty: false,
            restore_valid: true,
        }
    }

    fn push_chunk(&mut self, chunk: Vec<u8>) {
        let d = self.chunk_count >> DIR_SHIFT;
        if d == self.dir.len() {
            let mut block = Vec::with_capacity(DIR_LEN);
            block.push(Arc::new(chunk));
            self.dir.push(Arc::new(block));
        } else {
            Arc::make_mut(&mut self.dir[d]).push(Arc::new(chunk));
        }
        self.chunk_count += 1;
    }

    #[inline]
    fn chunk_is_unshared(&self, cid: usize) -> bool {
        let d = cid >> DIR_SHIFT;
        self.dir.get(d).is_some_and(|block| {
            Arc::strong_count(block) == 1
                && block
                    .get(cid & DIR_MASK)
                    .is_some_and(|c| Arc::strong_count(c) == 1)
        })
    }

    #[inline]
    fn recycle_min_free(&self) -> usize {
        if self.shift == LEAF_CHUNK_SHIFT {
            LEAF_RECYCLE_MIN_FREE
        } else {
            INNER_RECYCLE_MIN_FREE
        }
    }

    #[inline]
    fn set_free_bit(&mut self, idx: u32) {
        let word = (idx >> 6) as usize;
        if word >= self.free_bits.len() {
            self.free_bits.resize(word + 1, 0);
        }
        self.free_bits[word] |= 1u64 << (idx & 63);
    }

    #[inline]
    fn clear_free_bit(&mut self, idx: u32) {
        let word = (idx >> 6) as usize;
        if let Some(w) = self.free_bits.get_mut(word) {
            *w &= !(1u64 << (idx & 63));
        }
    }

    fn pop_from_chunk(&mut self, cid: u32) -> Option<u32> {
        let idx = self.free_by_chunk.get_mut(&cid)?.pop()?;
        if self.free_by_chunk.get(&cid).is_some_and(Vec::is_empty) {
            self.free_by_chunk.remove(&cid);
            if self.active_alloc_chunk == Some(cid) {
                self.active_alloc_chunk = None;
            }
        }
        self.clear_free_bit(idx);
        self.free_count -= 1;
        self.free_list_dirty = true;
        Some(idx)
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
        let c = (idx >> self.shift) as usize;
        let chunk = &self.dir[c >> DIR_SHIFT][c & DIR_MASK];
        let off = (idx as usize & (self.chunk_entries() - 1)) * self.entry;
        &chunk[off..off + self.entry]
    }

    pub(crate) fn chunk_count(&self) -> usize {
        self.chunk_count
    }

    /// Used bytes of chunk `i` (the last chunk may be partially used).
    pub(crate) fn used_chunk(&self, i: usize) -> &[u8] {
        let per = self.chunk_entries();
        let used = (self.len as usize).saturating_sub(i * per).min(per);
        &self.dir[i >> DIR_SHIFT][i & DIR_MASK][..used * self.entry]
    }

    #[inline]
    pub(crate) fn slot_mut(&mut self, idx: u32) -> &mut [u8] {
        let entries = self.chunk_entries();
        let entry = self.entry;
        let c = (idx >> self.shift) as usize;
        let block = Arc::make_mut(&mut self.dir[c >> DIR_SHIFT]);
        let chunk = Arc::make_mut(&mut block[c & DIR_MASK]);
        let off = (idx as usize & (entries - 1)) * entry;
        &mut chunk[off..off + entry]
    }

    pub(crate) fn snapshot(&self) -> SlabSnapshot {
        SlabSnapshot {
            entry: self.entry,
            shift: self.shift,
            len: self.len,
            chunk_count: self.chunk_count,
            dir: Arc::from(self.dir.as_slice()),
        }
    }

    fn alloc(&mut self) -> u32 {
        // 1. Keep draining the current active chunk so all slots in it share one CoW copy.
        if let Some(cid) = self.active_alloc_chunk {
            if let Some(idx) = self.pop_from_chunk(cid) {
                return idx;
            }
            self.active_alloc_chunk = None;
        }
        // 2. Pick a chunk that has accumulated enough free slots to amortize its CoW copy.
        while let Some(cid) = self.ready_chunks.pop() {
            if self.free_by_chunk.get(&cid).is_some_and(|v| !v.is_empty()) {
                self.active_alloc_chunk = Some(cid);
                if let Some(idx) = self.pop_from_chunk(cid) {
                    return idx;
                }
            }
        }
        // 3. If the tail chunk is unshared (strong_count == 1) and has free slots, reuse
        //    from it with zero CoW copies.
        if self.len > 0 && self.free_count > 0 {
            let tail_cid = (self.len - 1) >> self.shift;
            if self.chunk_is_unshared(tail_cid as usize)
                && self
                    .free_by_chunk
                    .get(&tail_cid)
                    .is_some_and(|v| !v.is_empty())
            {
                self.active_alloc_chunk = Some(tail_cid);
                if let Some(idx) = self.pop_from_chunk(tail_cid) {
                    return idx;
                }
            }
        }
        // 4. Bump-allocate into the tail chunk while fragmentation is below ~12.5%,
        //    avoiding CoW copies of shared chunks that only have a handful of free slots.
        let frag_cap = (self.len / 8).max(4096);
        if self.len < self.max_len && self.free_count < frag_cap {
            let idx = self.len;
            if (idx >> self.shift) as usize == self.chunk_count {
                self.push_chunk(vec![0u8; self.chunk_bytes()]);
            }
            self.len += 1;
            let words = (self.len as usize).div_ceil(64);
            if self.free_bits.len() < words {
                self.free_bits.resize(words, 0);
            }
            return idx;
        }
        // 5. Fallback: pick the chunk with the most free slots (keeps RAM strictly bounded).
        if let Some((&best_cid, _)) = self.free_by_chunk.iter().max_by_key(|(_, v)| v.len()) {
            self.active_alloc_chunk = Some(best_cid);
            if let Some(idx) = self.pop_from_chunk(best_cid) {
                return idx;
            }
        }
        // Final fallback if free_by_chunk is empty.
        let idx = self.len;
        assert!(
            idx < self.max_len,
            "xrpl-bonneville arena slab full ({} entries of {} bytes)",
            self.max_len,
            self.entry
        );
        if (idx >> self.shift) as usize == self.chunk_count {
            self.push_chunk(vec![0u8; self.chunk_bytes()]);
        }
        self.len += 1;
        let words = (self.len as usize).div_ceil(64);
        if self.free_bits.len() < words {
            self.free_bits.resize(words, 0);
        }
        idx
    }

    fn free(&mut self, idx: u32) {
        debug_assert!(!self.is_free(idx), "double free of arena entry {idx}");
        self.set_free_bit(idx);
        self.free_count += 1;
        self.free_list_dirty = true;
        let cid = idx >> self.shift;
        let min_free = self.recycle_min_free();
        let entry = self.free_by_chunk.entry(cid).or_default();
        entry.push(idx);
        if entry.len() == min_free {
            self.ready_chunks.push(cid);
        }
    }

    /// `true` if `idx` is on the free list (O(1) out-of-band bitmap check).
    #[inline]
    pub(crate) fn is_free(&self, idx: u32) -> bool {
        let word = (idx >> 6) as usize;
        self.free_bits
            .get(word)
            .is_some_and(|w| (w & (1u64 << (idx & 63))) != 0)
    }

    /// Writes the intrusive on-disk free list (`free_head` + zero marker word) into slab
    /// chunks before checkpoint serialization so `checkpoint.bin` stays 100% compatible.
    #[cfg(test)]
    pub(crate) fn materialize_free_list(&mut self) {
        if !self.free_list_dirty {
            return;
        }
        let mut all_free: Vec<u32> = Vec::with_capacity(self.free_count as usize);
        for slots in self.free_by_chunk.values() {
            all_free.extend_from_slice(slots);
        }
        // Sort by index so all writes to each chunk happen contiguously.
        all_free.sort_unstable();
        let mut head = NIL;
        for idx in all_free {
            let s = self.slot_mut(idx);
            s[..4].copy_from_slice(&head.to_le_bytes());
            s[MARK_OFF..MARK_OFF + 4].fill(0);
            head = idx;
        }
        self.free_head = head;
        self.free_list_dirty = false;
    }

    /// Entries handed out so far, including freed ones (high-water mark).
    pub(crate) fn len(&self) -> u32 {
        self.len
    }

    /// Maximum number of entries this slab can address.
    pub(crate) fn max_len(&self) -> u32 {
        self.max_len
    }

    /// Entries currently in use.
    pub(crate) fn live(&self) -> u64 {
        u64::from(self.len - self.free_count)
    }

    /// Bytes of RAM held by this slab (whole chunks plus the 2-level chunk directory).
    pub(crate) fn capacity_bytes(&self) -> u64 {
        (self.chunk_count * self.chunk_bytes()
            + self.chunk_count * std::mem::size_of::<Arc<Vec<u8>>>()
            + self.dir.capacity() * std::mem::size_of::<Arc<Vec<Arc<Vec<u8>>>>>()) as u64
    }

    pub(crate) fn meta(&self) -> SlabMeta {
        SlabMeta {
            entry: self.entry as u32,
            len: self.len,
            free_head: self.free_head,
            free_count: self.free_count,
        }
    }

    /// Returns the checkpoint [`SlabMeta`] that `materialize_free_list()` would produce
    /// without mutating any copy-on-write slab chunks.
    pub(crate) fn checkpoint_meta(&self) -> SlabMeta {
        let free_head = if !self.free_list_dirty {
            self.free_head
        } else {
            self.free_bits
                .iter()
                .enumerate()
                .rev()
                .find_map(|(w_idx, &w)| {
                    if w != 0 {
                        let bit = 63 - w.leading_zeros();
                        Some((w_idx as u32).saturating_mul(64).saturating_add(bit))
                    } else {
                        None
                    }
                })
                .unwrap_or(NIL)
        };
        SlabMeta {
            entry: self.entry as u32,
            len: self.len,
            free_head,
            free_count: self.free_count,
        }
    }

    /// Clones the compact out-of-band free-slot bitmap (`1 bit/slot`) if the intrusive
    /// free list has not been materialized into chunks yet.
    pub(crate) fn dirty_free_bits(&self) -> Option<Vec<u64>> {
        if self.free_list_dirty && self.free_count > 0 {
            Some(self.free_bits.clone())
        } else {
            None
        }
    }

    /// Clones the free-slot bitmap (`1 bit/slot`) for off-lock leaf iteration.
    pub(crate) fn free_bits_clone(&self) -> Vec<u64> {
        self.free_bits.clone()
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
        self.dir.clear();
        self.chunk_count = 0;
        self.len = meta.len;
        self.free_head = meta.free_head;
        self.free_count = meta.free_count;
        self.free_bits.clear();
        self.free_bits.resize((meta.len as usize).div_ceil(64), 0);
        self.free_by_chunk.clear();
        self.ready_chunks.clear();
        self.active_alloc_chunk = None;
        self.free_list_dirty = false;
        self.restore_valid = true;
        let per = self.chunk_entries();
        let n_chunks = (meta.len as usize).div_ceil(per);
        self.dir.reserve_exact(n_chunks.div_ceil(DIR_LEN));
        for i in 0..n_chunks {
            let mut chunk = vec![0u8; self.chunk_bytes()];
            let used = self.used_in_chunk(i, meta.len) * self.entry;
            fill(&mut chunk[..used])?;
            self.push_chunk(chunk);
        }
        // Populate out-of-band free_bits + free_by_chunk from the checkpoint's intrusive
        // free list and verify its integrity in a single pass.
        let mut cur = meta.free_head;
        let mut count = 0u32;
        let min_free = self.recycle_min_free();
        while cur != NIL {
            if cur >= self.len
                || count >= self.free_count
                || le_u32(&self.slot(cur)[MARK_OFF..MARK_OFF + 4]) != 0
                || self.is_free(cur)
            {
                self.restore_valid = false;
                break;
            }
            self.set_free_bit(cur);
            let cid = cur >> self.shift;
            let entry = self.free_by_chunk.entry(cid).or_default();
            entry.push(cur);
            if entry.len() == min_free {
                self.ready_chunks.push(cid);
            }
            cur = le_u32(&self.slot(cur)[..4]);
            count += 1;
        }
        if count != self.free_count {
            self.restore_valid = false;
        }
        Ok(())
    }

    /// Verifies that the free list has exact length `self.free_count` and every
    /// index is `< self.len`.
    pub(crate) fn validate_free_list(&self) -> bool {
        if !self.restore_valid {
            return false;
        }
        let mut count = 0u32;
        for slots in self.free_by_chunk.values() {
            for &idx in slots {
                if idx >= self.len || !self.is_free(idx) {
                    return false;
                }
                count += 1;
            }
        }
        count == self.free_count
    }

    fn clear(&mut self) {
        self.dir = Vec::new();
        self.chunk_count = 0;
        self.len = 0;
        self.free_head = NIL;
        self.free_count = 0;
        self.free_bits.clear();
        self.free_by_chunk.clear();
        self.ready_chunks.clear();
        self.active_alloc_chunk = None;
        self.free_list_dirty = false;
        self.restore_valid = true;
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

    /// Materializes intrusive on-disk free lists across all slabs prior to checkpointing.
    #[cfg(test)]
    pub(crate) fn materialize_free_lists(&mut self) {
        self.leaves.materialize_free_list();
        for s in &mut self.inner {
            s.materialize_free_list();
        }
    }

    /// Captures dirty free-slot bitmaps for all 17 slabs (`[leaves, inner[0..16]]`) so
    /// checkpoint serialization can materialize intrusive free lists off-lock without
    /// triggering CoW `Arc::make_mut` chunk copies under `FlatState`'s mutex.
    pub(crate) fn dirty_free_bits(&self) -> [Option<Vec<u64>>; 17] {
        std::array::from_fn(|i| {
            if i == 0 {
                self.leaves.dirty_free_bits()
            } else {
                self.inner[i - 1].dirty_free_bits()
            }
        })
    }

    /// Returns the checkpoint [`SlabMeta`] for all 17 slabs (`[leaves, inner[0..16]]`)
    /// matching `encode_meta`, used to cross-check off-lock free-list materialization.
    pub(crate) fn checkpoint_slab_metas(&self) -> [SlabMeta; 17] {
        std::array::from_fn(|i| {
            if i == 0 {
                self.leaves.checkpoint_meta()
            } else {
                self.inner[i - 1].checkpoint_meta()
            }
        })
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
