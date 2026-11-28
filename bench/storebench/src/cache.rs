//! Tree-node cache for the rippled-layout baselines.
//!
//! This stands in for rippled's `TreeNodeCache` (a `TaggedCache` keyed by node
//! hash). It is a SIMULATION, not rippled's code: a sharded, strictly bounded
//! LRU with a byte budget and/or an item limit, so that a baseline can be
//! given exactly the same RAM as the flat engine uses. Differences from
//! rippled are listed in REPORT.md (rippled's cache is age/target-size based,
//! takes one global mutex, and rippled additionally links fetched children
//! into their parent inner node, which this cache does not model).

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::util::{Hash, Key};

/// A decoded SHAMap node. Inner nodes are stored sparsely (bitmask + only the
/// non-empty child hashes), as recent rippled versions do in memory.
pub enum Node {
    Inner(InnerNode),
    Leaf(LeafNode),
}

pub struct InnerNode {
    /// Bit `i` set = branch `i` is non-empty.
    pub mask: u16,
    /// Child hashes of the non-empty branches, in branch order.
    pub hashes: Box<[Hash]>,
}

pub struct LeafNode {
    pub key: Key,
    pub data: Box<[u8]>,
}

impl InnerNode {
    pub fn from_full(full: &[Hash; 16]) -> Self {
        let mut mask = 0u16;
        let mut v = Vec::new();
        for (i, h) in full.iter().enumerate() {
            if *h != [0u8; 32] {
                mask |= 1 << i;
                v.push(*h);
            }
        }
        Self {
            mask,
            hashes: v.into_boxed_slice(),
        }
    }

    #[inline]
    pub fn child(&self, branch: usize) -> Option<&Hash> {
        let bit = 1u16 << branch;
        if self.mask & bit == 0 {
            return None;
        }
        let idx = (self.mask & (bit - 1)).count_ones() as usize;
        Some(&self.hashes[idx])
    }

    pub fn to_full(&self) -> [Hash; 16] {
        let mut out = [[0u8; 32]; 16];
        let mut idx = 0;
        for (i, slot) in out.iter_mut().enumerate() {
            if self.mask & (1 << i) != 0 {
                *slot = self.hashes[idx];
                idx += 1;
            }
        }
        out
    }

    pub fn branch_count(&self) -> usize {
        self.mask.count_ones() as usize
    }
}

/// Fixed per-entry overhead charged against the byte budget: hash-map slot
/// (36 B key+index at 7/8 load), LRU entry (key, Arc, links, cost: 56 B), Arc
/// header (16 B), enum + box headers and allocator rounding.
pub const ENTRY_OVERHEAD: usize = 176;

impl Node {
    /// Heap bytes of the node payload.
    pub fn payload_bytes(&self) -> usize {
        match self {
            Node::Inner(i) => i.hashes.len() * 32 + 24,
            Node::Leaf(l) => l.data.len() + 32 + 16,
        }
    }
    pub fn cost(&self) -> usize {
        self.payload_bytes() + ENTRY_OVERHEAD
    }
}

/// Node hashes are already uniformly distributed: use 8 of their bytes.
#[derive(Default)]
pub struct IdHasher(u64);

impl Hasher for IdHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        // [u8; 32] hashes as a length-prefixed slice on some paths; only take
        // the first 8 bytes of a 32-byte write.
        if bytes.len() >= 8 {
            self.0 = u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"));
        }
    }
    #[inline]
    fn write_usize(&mut self, _i: usize) {}
}

type IdBuild = BuildHasherDefault<IdHasher>;

const NIL: u32 = u32::MAX;

struct Entry {
    key: Hash,
    node: Option<Arc<Node>>,
    prev: u32,
    next: u32,
    cost: u32,
}

struct Shard {
    map: HashMap<Hash, u32, IdBuild>,
    entries: Vec<Entry>,
    free: Vec<u32>,
    head: u32,
    tail: u32,
    bytes: usize,
}

impl Shard {
    fn new() -> Self {
        Self {
            map: HashMap::default(),
            entries: Vec::new(),
            free: Vec::new(),
            head: NIL,
            tail: NIL,
            bytes: 0,
        }
    }

    fn unlink(&mut self, i: u32) {
        let (p, n) = {
            let e = &self.entries[i as usize];
            (e.prev, e.next)
        };
        if p != NIL {
            self.entries[p as usize].next = n;
        } else {
            self.head = n;
        }
        if n != NIL {
            self.entries[n as usize].prev = p;
        } else {
            self.tail = p;
        }
    }

    fn push_front(&mut self, i: u32) {
        let h = self.head;
        {
            let e = &mut self.entries[i as usize];
            e.prev = NIL;
            e.next = h;
        }
        if h != NIL {
            self.entries[h as usize].prev = i;
        } else {
            self.tail = i;
        }
        self.head = i;
    }

    fn evict_tail(&mut self) -> bool {
        let t = self.tail;
        if t == NIL {
            return false;
        }
        self.unlink(t);
        let e = &mut self.entries[t as usize];
        self.bytes -= e.cost as usize;
        e.node = None;
        let key = e.key;
        self.map.remove(&key);
        self.free.push(t);
        true
    }
}

/// Sharded LRU of decoded tree nodes.
pub struct NodeCache {
    shards: Vec<Mutex<Shard>>,
    budget_per_shard: usize,
    items_per_shard: usize,
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub evictions: AtomicU64,
}

const SHARDS: usize = 64;

impl NodeCache {
    /// `budget_bytes == 0` and `max_items == 0` disables caching entirely.
    /// A zero in one of them means "no limit of that kind".
    pub fn new(budget_bytes: u64, max_items: u64) -> Self {
        let per = |v: u64| -> usize {
            if v == 0 {
                usize::MAX
            } else {
                ((v as usize) / SHARDS).max(1)
            }
        };
        let disabled = budget_bytes == 0 && max_items == 0;
        Self {
            shards: (0..SHARDS).map(|_| Mutex::new(Shard::new())).collect(),
            budget_per_shard: if disabled { 0 } else { per(budget_bytes) },
            items_per_shard: if disabled { 0 } else { per(max_items) },
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    #[inline]
    fn shard(&self, key: &Hash) -> &Mutex<Shard> {
        &self.shards[(key[9] as usize) % SHARDS]
    }

    pub fn get(&self, key: &Hash) -> Option<Arc<Node>> {
        if self.budget_per_shard == 0 {
            return None;
        }
        let mut s = self.shard(key).lock().expect("cache lock");
        match s.map.get(key).copied() {
            Some(i) => {
                if s.head != i {
                    s.unlink(i);
                    s.push_front(i);
                }
                let n = s.entries[i as usize].node.clone();
                drop(s);
                self.hits.fetch_add(1, Ordering::Relaxed);
                n
            }
            None => {
                drop(s);
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    pub fn insert(&self, key: Hash, node: Arc<Node>) {
        if self.budget_per_shard == 0 {
            return;
        }
        let cost = node.cost();
        let mut evicted = 0u64;
        let mut s = self.shard(&key).lock().expect("cache lock");
        if let Some(i) = s.map.get(&key).copied() {
            // Content-addressed: same hash, same node. Just refresh.
            if s.head != i {
                s.unlink(i);
                s.push_front(i);
            }
            return;
        }
        let entry = Entry {
            key,
            node: Some(node),
            prev: NIL,
            next: NIL,
            cost: cost as u32,
        };
        let i = match s.free.pop() {
            Some(i) => {
                s.entries[i as usize] = entry;
                i
            }
            None => {
                s.entries.push(entry);
                (s.entries.len() - 1) as u32
            }
        };
        s.map.insert(key, i);
        s.push_front(i);
        s.bytes += cost;
        while (s.bytes > self.budget_per_shard || s.map.len() > self.items_per_shard)
            && s.map.len() > 1
        {
            if !s.evict_tail() {
                break;
            }
            evicted += 1;
        }
        drop(s);
        if evicted > 0 {
            self.evictions.fetch_add(evicted, Ordering::Relaxed);
        }
    }

    /// (entries, accounted bytes) currently held.
    pub fn usage(&self) -> (u64, u64) {
        let mut n = 0u64;
        let mut b = 0u64;
        for s in &self.shards {
            let s = s.lock().expect("cache lock");
            n += s.map.len() as u64;
            b += s.bytes as u64;
        }
        (n, b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(n: u8, len: usize) -> (Hash, Arc<Node>) {
        let mut h = [n; 32];
        h[9] = 0; // same shard
        h[0] = n;
        (
            h,
            Arc::new(Node::Leaf(LeafNode {
                key: [n; 32],
                data: vec![n; len].into_boxed_slice(),
            })),
        )
    }

    #[test]
    fn sparse_inner_roundtrip() {
        let mut full = [[0u8; 32]; 16];
        full[0] = [1; 32];
        full[7] = [8; 32];
        full[15] = [16; 32];
        let i = InnerNode::from_full(&full);
        assert_eq!(i.branch_count(), 3);
        assert_eq!(i.child(7), Some(&[8u8; 32]));
        assert_eq!(i.child(15), Some(&[16u8; 32]));
        assert_eq!(i.child(1), None);
        assert_eq!(i.to_full(), full);
    }

    #[test]
    fn lru_evicts_least_recently_used_within_budget() {
        // All test keys land in one shard; give that shard room for ~3 leaves.
        let one = leaf(1, 100).1.cost() as u64;
        let c = NodeCache::new(one * 3 * SHARDS as u64 + SHARDS as u64, 0);
        for n in 1..=3u8 {
            let (h, node) = leaf(n, 100);
            c.insert(h, node);
        }
        assert!(c.get(&leaf(1, 100).0).is_some()); // touch 1: now 2 is LRU
        let (h4, n4) = leaf(4, 100);
        c.insert(h4, n4);
        assert!(c.get(&leaf(2, 100).0).is_none());
        assert!(c.get(&leaf(1, 100).0).is_some());
        assert!(c.get(&leaf(3, 100).0).is_some());
        assert!(c.get(&h4).is_some());
        let (items, bytes) = c.usage();
        assert_eq!(items, 3);
        assert!(bytes <= one * 3);
        assert_eq!(c.evictions.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn item_limit_and_disabled_cache() {
        let c = NodeCache::new(0, 2 * SHARDS as u64);
        for n in 1..=5u8 {
            let (h, node) = leaf(n, 10);
            c.insert(h, node);
        }
        assert_eq!(c.usage().0, 2);
        let off = NodeCache::new(0, 0);
        let (h, node) = leaf(1, 10);
        off.insert(h, node);
        assert!(off.get(&h).is_none());
        assert_eq!(off.usage().0, 0);
    }
}
