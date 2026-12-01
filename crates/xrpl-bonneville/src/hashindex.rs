//! By-hash node index for `TMGetObjectByHash`-style lookups.
//!
//! The table stores only 4-byte node references; the 32-byte hashes stay in the
//! arena, so an indexed node costs about 5-8 bytes instead of 40+. The first
//! eight bytes of the node hash (already uniformly distributed) are the table
//! hash. Two nodes with identical content have identical hashes and may both be
//! present; lookups return either, removals match the exact reference.

use hashbrown::HashTable;

use crate::arena::{Arena, ArenaSnapshot};
use crate::util::{le_u32, le_u64};
use crate::Hash;

/// Byte offset of the free-slot marker word inside both leaf and inner slab entries.
const MARK_OFF: usize = 32;
/// Bit shift of the inner node slab class in a 32-bit inner node reference.
const CLASS_SHIFT: u32 = 28;

/// What a hash resolved to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Indexed {
    Inner(u32),
    Leaf(u32),
}

#[inline]
fn table_hash(h: &Hash) -> u64 {
    le_u64(&h[..8])
}

#[derive(Default)]
pub(crate) struct HashIndex {
    inner: HashTable<u32>,
    leaves: HashTable<u32>,
}

impl HashIndex {
    pub(crate) fn reserve(&mut self, arena: &Arena, inner: usize, leaves: usize) {
        self.inner
            .reserve(inner, |&n| table_hash(&arena.inner(n).hash()));
        self.leaves
            .reserve(leaves, |&l| table_hash(&arena.leaf_hash(l)));
    }

    pub(crate) fn insert_inner(&mut self, arena: &Arena, n: u32) {
        let h = table_hash(&arena.inner(n).hash());
        self.inner
            .insert_unique(h, n, |&m| table_hash(&arena.inner(m).hash()));
    }

    pub(crate) fn insert_leaf(&mut self, arena: &Arena, l: u32) {
        let h = table_hash(&arena.leaf_hash(l));
        self.leaves
            .insert_unique(h, l, |&m| table_hash(&arena.leaf_hash(m)));
    }

    /// Removes inner node `n` (must be called while `n` is still allocated).
    pub(crate) fn remove_inner(&mut self, arena: &Arena, n: u32) {
        let h = table_hash(&arena.inner(n).hash());
        if let Ok(entry) = self.inner.find_entry(h, |&m| m == n) {
            entry.remove();
        }
    }

    /// Removes leaf `l` (must be called while `l` is still allocated).
    pub(crate) fn remove_leaf(&mut self, arena: &Arena, l: u32) {
        let h = table_hash(&arena.leaf_hash(l));
        if let Ok(entry) = self.leaves.find_entry(h, |&m| m == l) {
            entry.remove();
        }
    }

    pub(crate) fn find_in_snapshot(&self, arena: &ArenaSnapshot, hash: &Hash) -> Option<Indexed> {
        let h = table_hash(hash);
        if let Some(&n) = self.inner.find(h, |&m| arena.inner(m).hash() == *hash) {
            return Some(Indexed::Inner(n));
        }
        self.leaves
            .find(h, |&m| arena.leaf_hash(m) == *hash)
            .map(|&l| Indexed::Leaf(l))
    }

    /// Builds a full by-hash index for every live node in `arena`, constructing
    /// the inner and leaf tables in parallel across two threads with contiguous
    /// chunk scans.
    pub(crate) fn rebuild_full(arena: &Arena) -> Self {
        let (inner, leaves) = rayon::join(
            || {
                let mut table = HashTable::with_capacity(arena.live_inner() as usize);
                for (class, slab) in arena.inner.iter().enumerate() {
                    let entry_size = slab.meta().entry as usize;
                    let class_bits = (class as u32) << CLASS_SHIFT;
                    let mut idx = 0u32;
                    for c in 0..slab.chunk_count() {
                        for slot in slab.used_chunk(c).chunks_exact(entry_size) {
                            if le_u32(&slot[MARK_OFF..MARK_OFF + 4]) != 0 {
                                let h = le_u64(&slot[..8]);
                                let n = class_bits | idx;
                                table.insert_unique(h, n, |&m| table_hash(&arena.inner(m).hash()));
                            }
                            idx += 1;
                        }
                    }
                }
                table
            },
            || {
                let mut table = HashTable::with_capacity(arena.leaves.live() as usize);
                let slab = &arena.leaves;
                let entry_size = slab.meta().entry as usize;
                let mut idx = 0u32;
                for c in 0..slab.chunk_count() {
                    for slot in slab.used_chunk(c).chunks_exact(entry_size) {
                        if le_u32(&slot[MARK_OFF..MARK_OFF + 4]) != 0 {
                            let h = le_u64(&slot[..8]);
                            table.insert_unique(h, idx, |&m| table_hash(&arena.leaf_hash(m)));
                        }
                        idx += 1;
                    }
                }
                table
            },
        );
        Self { inner, leaves }
    }

    pub(crate) fn clear(&mut self) {
        self.inner = HashTable::new();
        self.leaves = HashTable::new();
    }

    pub(crate) fn len(&self) -> usize {
        self.inner.len() + self.leaves.len()
    }

    /// Bytes of RAM held by both tables.
    pub(crate) fn ram_bytes(&self) -> u64 {
        (self.inner.allocation_size() + self.leaves.allocation_size()) as u64
    }
}
