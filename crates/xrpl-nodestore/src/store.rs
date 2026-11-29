//! Abstract [`NodeStore`] trait shared across in-memory and disk backends.

use xrpl_crypto::HashPrefix;
use xrpl_shamap::LEDGER_HEADER_PREFIXED_LEN;

use crate::error::NodeStoreError;
use crate::object::{NodeObject, NodeObjectType};

/// Thread-safe persistence interface for content-addressable [`NodeObject`]s.
pub trait NodeStore: Send + Sync {
    /// Fetches the [`NodeObject`] stored under `hash`, returning `Ok(None)` if absent.
    fn fetch(&self, hash: &[u8; 32]) -> Result<Option<NodeObject>, NodeStoreError>;

    /// Persists `obj` idempotently (first-write-wins if `obj.hash` already exists).
    fn store(&self, obj: NodeObject) -> Result<(), NodeStoreError>;

    /// Persists all objects in `objs` idempotently as a batch.
    fn store_batch(&self, objs: &[NodeObject]) -> Result<(), NodeStoreError>;

    /// Returns `true` if `hash` is present in the store.
    fn contains(&self, hash: &[u8; 32]) -> Result<bool, NodeStoreError> {
        Ok(self.fetch(hash)?.is_some())
    }

    /// Flushes any buffered writes and metadata index state to durable storage.
    fn sync(&self) -> Result<(), NodeStoreError> {
        Ok(())
    }

    /// Looks up the ledger hash recorded for ledger sequence `seq`.
    fn fetch_ledger_hash_by_seq(&self, _seq: u32) -> Result<Option<[u8; 32]>, NodeStoreError> {
        Ok(None)
    }

    /// Records a `ledger_seq -> ledger_hash` mapping for sequence-based lookups.
    fn record_ledger_seq(&self, _seq: u32, _hash: [u8; 32]) -> Result<(), NodeStoreError> {
        Ok(())
    }
}

/// Extracts the ledger sequence from a `HotLedger` [`NodeObject`] whose payload is a
/// canonical 122-byte `LWR\0 || 118B` header.
#[must_use]
pub(crate) fn extract_ledger_seq(obj: &NodeObject) -> Option<u32> {
    extract_ledger_seq_parts(obj.object_type, &obj.data)
}

#[must_use]
pub(crate) fn extract_ledger_seq_parts(object_type: NodeObjectType, data: &[u8]) -> Option<u32> {
    if object_type != NodeObjectType::HotLedger
        || data.len() != LEDGER_HEADER_PREFIXED_LEN
        || data[..4] != HashPrefix::LedgerMaster.as_bytes()
    {
        return None;
    }
    let bytes: [u8; 4] = data[4..8].try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}
