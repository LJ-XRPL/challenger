//! Safe-Rust bounded `O(1)` LRU read cache backed by a `HashMap` and index-arena list.

use std::collections::HashMap;
use std::hash::Hash;

/// Runtime hit/miss and occupancy statistics for an [`LruCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CacheStats {
    /// Number of cache lookups that returned a cached value.
    pub hits: u64,
    /// Number of cache lookups that missed.
    pub misses: u64,
    /// Current number of cached entries.
    pub len: usize,
    /// Maximum number of entries allowed in the cache (`0` = disabled).
    pub capacity: usize,
}

#[derive(Debug)]
struct Entry<K, V> {
    key: K,
    value: V,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Bounded `O(1)` LRU cache implemented in pure safe Rust.
///
/// A `capacity` of `0` disables caching completely (all inserts are no-ops and
/// all lookups record misses).
#[derive(Debug)]
pub struct LruCache<K, V> {
    capacity: usize,
    map: HashMap<K, usize>,
    entries: Vec<Option<Entry<K, V>>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    hits: u64,
    misses: u64,
}

impl<K, V> LruCache<K, V>
where
    K: Eq + Hash + Clone,
{
    /// Creates an empty [`LruCache`] with the given maximum `capacity`.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            map: HashMap::with_capacity(capacity.min(1024)),
            entries: Vec::with_capacity(capacity.min(1024)),
            free: Vec::new(),
            head: None,
            tail: None,
            hits: 0,
            misses: 0,
        }
    }

    /// Returns the configured maximum capacity (`0` means caching is disabled).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the current number of cached entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Returns `true` if the cache contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Returns a snapshot of cache hit/miss and occupancy counters.
    #[must_use]
    pub fn stats(&self) -> CacheStats {
        CacheStats {
            hits: self.hits,
            misses: self.misses,
            len: self.map.len(),
            capacity: self.capacity,
        }
    }

    /// Looks up `key`, promoting it to most-recently-used on a hit.
    pub fn get(&mut self, key: &K) -> Option<&V> {
        if self.capacity == 0 {
            self.misses += 1;
            return None;
        }
        let Some(&idx) = self.map.get(key) else {
            self.misses += 1;
            return None;
        };
        self.hits += 1;
        self.move_to_front(idx);
        self.entries[idx].as_ref().map(|e| &e.value)
    }

    /// Inserts or updates `(key, value)` as most-recently-used, evicting the
    /// least-recently-used entry if at capacity.
    pub fn insert(&mut self, key: K, value: V) {
        if self.capacity == 0 {
            return;
        }
        if let Some(&idx) = self.map.get(&key) {
            if let Some(entry) = self.entries[idx].as_mut() {
                entry.value = value;
            }
            self.move_to_front(idx);
            return;
        }

        if self.map.len() >= self.capacity {
            if let Some(lru_idx) = self.tail {
                self.unlink(lru_idx);
                if let Some(old) = self.entries[lru_idx].take() {
                    self.map.remove(&old.key);
                }
                self.entries[lru_idx] = Some(Entry {
                    key: key.clone(),
                    value,
                    prev: None,
                    next: None,
                });
                self.map.insert(key, lru_idx);
                self.push_front(lru_idx);
                return;
            }
        }

        let idx = if let Some(free_idx) = self.free.pop() {
            self.entries[free_idx] = Some(Entry {
                key: key.clone(),
                value,
                prev: None,
                next: None,
            });
            free_idx
        } else {
            let new_idx = self.entries.len();
            self.entries.push(Some(Entry {
                key: key.clone(),
                value,
                prev: None,
                next: None,
            }));
            new_idx
        };
        self.map.insert(key, idx);
        self.push_front(idx);
    }

    /// Removes `key` from the cache, returning its value if present.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let idx = self.map.remove(key)?;
        self.unlink(idx);
        let entry = self.entries[idx].take()?;
        self.free.push(idx);
        Some(entry.value)
    }

    /// Clears all entries from the cache without resetting hit/miss counters.
    pub fn clear(&mut self) {
        self.map.clear();
        self.entries.clear();
        self.free.clear();
        self.head = None;
        self.tail = None;
    }

    fn unlink(&mut self, idx: usize) {
        let (prev, next) = match self.entries[idx].as_mut() {
            Some(entry) => {
                let p = entry.prev.take();
                let n = entry.next.take();
                (p, n)
            }
            None => return,
        };

        match prev {
            Some(p) => {
                if let Some(pe) = self.entries[p].as_mut() {
                    pe.next = next;
                }
            }
            None => {
                self.head = next;
            }
        }

        match next {
            Some(n) => {
                if let Some(ne) = self.entries[n].as_mut() {
                    ne.prev = prev;
                }
            }
            None => {
                self.tail = prev;
            }
        }
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        if let Some(entry) = self.entries[idx].as_mut() {
            entry.prev = None;
            entry.next = old_head;
        }
        match old_head {
            Some(h) => {
                if let Some(he) = self.entries[h].as_mut() {
                    he.prev = Some(idx);
                }
            }
            None => {
                self.tail = Some(idx);
            }
        }
        self.head = Some(idx);
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.unlink(idx);
        self.push_front(idx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lru_zero_capacity_disables_caching() {
        let mut cache = LruCache::new(0);
        cache.insert(1u32, "one");
        assert_eq!(cache.len(), 0);
        assert!(cache.is_empty());
        assert_eq!(cache.get(&1), None);
        assert_eq!(
            cache.stats(),
            CacheStats {
                hits: 0,
                misses: 1,
                len: 0,
                capacity: 0,
            }
        );
    }

    #[test]
    fn test_lru_capacity_one() {
        let mut cache = LruCache::new(1);
        cache.insert(1u32, 10u32);
        assert_eq!(cache.get(&1), Some(&10));
        cache.insert(2, 20);
        assert_eq!(cache.get(&1), None);
        assert_eq!(cache.get(&2), Some(&20));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn test_lru_eviction_promotion_and_update() {
        let mut cache = LruCache::new(3);
        cache.insert(1u32, 10u32);
        cache.insert(2, 20);
        cache.insert(3, 30);
        // Order: 3 (MRU), 2, 1 (LRU). Promote 1:
        assert_eq!(cache.get(&1), Some(&10));
        // Order: 1 (MRU), 3, 2 (LRU). Update 2 in place without evicting:
        cache.insert(2, 200);
        assert_eq!(cache.len(), 3);
        // Order: 2 (MRU), 1, 3 (LRU). Insert 4 -> evicts 3:
        cache.insert(4, 40);
        assert_eq!(cache.get(&3), None);
        assert_eq!(cache.get(&1), Some(&10));
        assert_eq!(cache.get(&2), Some(&200));
        assert_eq!(cache.get(&4), Some(&40));

        assert_eq!(cache.remove(&2), Some(200));
        assert_eq!(cache.len(), 2);
        cache.insert(5, 50);
        assert_eq!(cache.len(), 3);
        assert_eq!(cache.get(&5), Some(&50));
    }
}
