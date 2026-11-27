//! Thread-safe in-memory [`NodeStore`] backend.

use std::collections::HashMap;
use std::sync::RwLock;

use crate::error::NodeStoreError;
use crate::object::NodeObject;
use crate::store::{extract_ledger_seq, NodeStore};

#[derive(Debug, Default)]
struct MemoryInner {
    objects: HashMap<[u8; 32], NodeObject>,
    seq_index: HashMap<u32, [u8; 32]>,
}

/// Thread-safe in-memory `NodeStore` backed by an `RwLock<HashMap>` and a
/// ledger sequence index (`seq -> ledger_hash`).
#[derive(Debug, Default)]
pub struct MemoryNodeStore {
    inner: RwLock<MemoryInner>,
}

impl MemoryNodeStore {
    /// Creates an empty [`MemoryNodeStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of unique [`NodeObject`]s stored.
    pub fn len(&self) -> Result<usize, NodeStoreError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        Ok(guard.objects.len())
    }

    /// Returns `true` if the store contains no objects.
    pub fn is_empty(&self) -> Result<bool, NodeStoreError> {
        Ok(self.len()? == 0)
    }

    /// Visits stored [`NodeObject`]s until `visitor` returns `false` or all objects
    /// have been visited.
    ///
    /// Snapshots the stored objects under the read lock and releases the lock
    /// before invoking `visitor` so re-entrant calls (e.g. `store()`) do not deadlock.
    pub fn for_each(
        &self,
        mut visitor: impl FnMut(&NodeObject) -> bool,
    ) -> Result<(), NodeStoreError> {
        let snapshot: Vec<NodeObject> = {
            let guard = self
                .inner
                .read()
                .map_err(|_| NodeStoreError::LockPoisoned)?;
            guard.objects.values().cloned().collect()
        };
        for obj in &snapshot {
            if !visitor(obj) {
                break;
            }
        }
        Ok(())
    }

    fn insert_if_absent(inner: &mut MemoryInner, obj: NodeObject) {
        if inner.objects.contains_key(&obj.hash) {
            return;
        }
        if let Some(seq) = extract_ledger_seq(&obj) {
            inner.seq_index.insert(seq, obj.hash);
        }
        inner.objects.insert(obj.hash, obj);
    }
}

impl NodeStore for MemoryNodeStore {
    fn fetch(&self, hash: &[u8; 32]) -> Result<Option<NodeObject>, NodeStoreError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        Ok(guard.objects.get(hash).cloned())
    }

    fn store(&self, obj: NodeObject) -> Result<(), NodeStoreError> {
        if obj.data.is_empty() {
            return Err(NodeStoreError::InvalidObject(
                "NodeObject payload cannot be empty".to_owned(),
            ));
        }
        let mut guard = self
            .inner
            .write()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        Self::insert_if_absent(&mut guard, obj);
        Ok(())
    }

    fn store_batch(&self, objs: &[NodeObject]) -> Result<(), NodeStoreError> {
        for obj in objs {
            if obj.data.is_empty() {
                return Err(NodeStoreError::InvalidObject(
                    "NodeObject payload cannot be empty".to_owned(),
                ));
            }
        }
        if objs.is_empty() {
            return Ok(());
        }
        let mut guard = self
            .inner
            .write()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        for obj in objs {
            Self::insert_if_absent(&mut guard, obj.clone());
        }
        Ok(())
    }

    fn contains(&self, hash: &[u8; 32]) -> Result<bool, NodeStoreError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        Ok(guard.objects.contains_key(hash))
    }

    fn fetch_ledger_hash_by_seq(&self, seq: u32) -> Result<Option<[u8; 32]>, NodeStoreError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        Ok(guard.seq_index.get(&seq).copied())
    }

    fn record_ledger_seq(&self, seq: u32, hash: [u8; 32]) -> Result<(), NodeStoreError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| NodeStoreError::LockPoisoned)?;
        guard.seq_index.insert(seq, hash);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::NodeObjectType;
    use xrpl_shamap::LedgerHeader;

    #[test]
    fn test_memory_store_idempotent_and_seq_index() {
        let store = MemoryNodeStore::new();
        assert!(store.is_empty().unwrap());

        let first = NodeObject::new(NodeObjectType::HotAccountNode, [0x11; 32], vec![1, 2, 3]);
        let duplicate = NodeObject::new(NodeObjectType::HotAccountNode, [0x11; 32], vec![9, 9, 9]);
        store.store(first.clone()).unwrap();
        store.store(duplicate).unwrap();

        assert_eq!(store.len().unwrap(), 1);
        assert_eq!(store.fetch(&[0x11; 32]).unwrap(), Some(first));
        assert_eq!(store.fetch(&[0x22; 32]).unwrap(), None);
        assert!(store.contains(&[0x11; 32]).unwrap());
        assert!(!store.contains(&[0x22; 32]).unwrap());

        let mut header = LedgerHeader {
            ledger_seq: 42,
            drops: 100_000_000_000_000_000,
            close_time_resolution: 10,
            ..LedgerHeader::default()
        };
        header.update_hash();
        let ledger_obj = NodeObject::from_ledger_header(&header);
        store.store(ledger_obj).unwrap();
        assert_eq!(
            store.fetch_ledger_hash_by_seq(42).unwrap(),
            Some(header.hash)
        );
    }

    #[test]
    fn test_memory_store_rejects_empty_payload_and_allows_reentrant_for_each() {
        let store = MemoryNodeStore::new();
        let valid = NodeObject::new(NodeObjectType::HotAccountNode, [0x01; 32], vec![1, 2, 3]);
        let empty = NodeObject::new(NodeObjectType::HotAccountNode, [0x02; 32], vec![]);

        assert!(matches!(
            store.store(empty.clone()),
            Err(NodeStoreError::InvalidObject(_))
        ));
        assert!(matches!(
            store.store_batch(&[valid.clone(), empty]),
            Err(NodeStoreError::InvalidObject(_))
        ));
        // Batch validation happens up-front so `valid` is not partially committed.
        assert!(!store.contains(&valid.hash).unwrap());

        store.store(valid.clone()).unwrap();
        let extra = NodeObject::new(NodeObjectType::HotTransactionNode, [0x03; 32], vec![4, 5]);
        let mut visited = Vec::new();
        store
            .for_each(|obj| {
                visited.push(obj.hash);
                store.store(extra.clone()).unwrap();
                store.record_ledger_seq(7, extra.hash).unwrap();
                true
            })
            .unwrap();

        assert_eq!(visited, vec![valid.hash]);
        assert_eq!(store.len().unwrap(), 2);
        assert_eq!(store.fetch(&extra.hash).unwrap(), Some(extra.clone()));
        assert_eq!(store.fetch_ledger_hash_by_seq(7).unwrap(), Some(extra.hash));
    }
}
