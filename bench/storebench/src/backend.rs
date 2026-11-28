//! Node-store backends for the rippled-layout baselines: content-addressed
//! node objects keyed by 32-byte hash.

#[cfg(test)]
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(test)]
use std::sync::RwLock;

use serde_json::{json, Value};

use crate::util::Hash;

/// rippled `NodeObjectType::Ledger` (hotLEDGER).
pub const TYPE_LEDGER: u8 = 1;
/// rippled `NodeObjectType::AccountNode` (hotACCOUNT_NODE).
pub const TYPE_ACCOUNT_NODE: u8 = 3;

/// One node object: (hash, NodeObjectType, payload = serializeWithPrefix bytes).
pub type NodeObject = (Hash, u8, Vec<u8>);

pub trait NodeBackend: Send + Sync {
    /// rippled `Backend::storeBatch`. `sync` requests an fsync of this batch
    /// where the backend supports it.
    fn store_batch(&mut self, batch: &[NodeObject], sync: bool) -> Result<(), String>;
    /// rippled `Backend::fetch`.
    fn fetch(&self, hash: &Hash) -> Result<Option<(u8, Vec<u8>)>, String>;
    /// Make everything written so far durable.
    fn sync(&mut self) -> Result<(), String>;
    /// Bring background work (compaction) to rest; no-op where there is none.
    fn settle(&mut self) -> Result<(), String>;
    fn close(self: Box<Self>) -> Result<(), String>;
    fn info(&self) -> Value;
}

/// Counters shared by all backends.
#[derive(Default)]
pub struct BackendCounters {
    pub stored: AtomicU64,
    pub stored_existing: AtomicU64,
    pub stored_payload_bytes: AtomicU64,
    pub fetches: AtomicU64,
    pub fetch_misses: AtomicU64,
}

impl BackendCounters {
    pub fn json(&self) -> Value {
        json!({
            "nodes_stored": self.stored.load(Ordering::Relaxed),
            "nodes_already_present": self.stored_existing.load(Ordering::Relaxed),
            "stored_payload_bytes": self.stored_payload_bytes.load(Ordering::Relaxed),
            "backend_fetches": self.fetches.load(Ordering::Relaxed),
            "backend_fetch_misses": self.fetch_misses.load(Ordering::Relaxed),
        })
    }
}

// ------------------------------------------------------------------ memory

/// In-memory backend, for unit tests only.
#[cfg(test)]
#[derive(Default)]
pub struct MemBackend {
    map: RwLock<HashMap<Hash, (u8, Vec<u8>)>>,
    pub counters: BackendCounters,
}

#[cfg(test)]
impl NodeBackend for MemBackend {
    fn store_batch(&mut self, batch: &[NodeObject], _sync: bool) -> Result<(), String> {
        let mut m = self.map.write().expect("lock");
        for (h, t, d) in batch {
            self.counters.stored.fetch_add(1, Ordering::Relaxed);
            self.counters
                .stored_payload_bytes
                .fetch_add(d.len() as u64, Ordering::Relaxed);
            m.insert(*h, (*t, d.clone()));
        }
        Ok(())
    }
    fn fetch(&self, hash: &Hash) -> Result<Option<(u8, Vec<u8>)>, String> {
        self.counters.fetches.fetch_add(1, Ordering::Relaxed);
        Ok(self.map.read().expect("lock").get(hash).cloned())
    }
    fn sync(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn settle(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn close(self: Box<Self>) -> Result<(), String> {
        Ok(())
    }
    fn info(&self) -> Value {
        json!({ "backend": "mem", "counters": self.counters.json() })
    }
}

// -------------------------------------------------------------------- NuDB

/// rippled's NuDB backend: real NuDB 2.0.9, values encoded by rippled's
/// `nodeobjectCompress` inside the shim.
#[cfg(feature = "nudb")]
pub struct NudbBackend {
    db: Option<storebench_native::NuDb>,
    dir: std::path::PathBuf,
    burst_bytes: u64,
    block_size: u64,
    pub counters: BackendCounters,
}

#[cfg(feature = "nudb")]
impl NudbBackend {
    /// `burst_mb`: rippled passes `megabytes(SizedItem::BurstSize)`, 32 MB at
    /// node_size "large". `block_size`: `nudb_block_size=4096` in the shipped
    /// example config (also NuDB's default).
    pub fn open(dir: &Path, create: bool, burst_mb: u64, block_size: u64) -> Result<Self, String> {
        let burst_bytes = burst_mb * 1024 * 1024;
        let db = storebench_native::NuDb::open(dir, create, burst_bytes, block_size)?;
        Ok(Self {
            db: Some(db),
            dir: dir.to_path_buf(),
            burst_bytes,
            block_size,
            counters: BackendCounters::default(),
        })
    }

    fn db(&self) -> &storebench_native::NuDb {
        self.db.as_ref().expect("nudb open")
    }
}

#[cfg(feature = "nudb")]
impl NodeBackend for NudbBackend {
    fn store_batch(&mut self, batch: &[NodeObject], _sync: bool) -> Result<(), String> {
        // NuDBBackend::storeBatch: a loop of doInsert(); NuDB commits in its
        // own background thread (once a second or when the burst is reached).
        let db = self.db();
        for (h, t, d) in batch {
            match db.insert(h, *t, d)? {
                storebench_native::Inserted::New => {
                    self.counters.stored.fetch_add(1, Ordering::Relaxed);
                    self.counters
                        .stored_payload_bytes
                        .fetch_add(d.len() as u64, Ordering::Relaxed);
                }
                storebench_native::Inserted::Exists => {
                    self.counters
                        .stored_existing
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        Ok(())
    }
    fn fetch(&self, hash: &Hash) -> Result<Option<(u8, Vec<u8>)>, String> {
        self.counters.fetches.fetch_add(1, Ordering::Relaxed);
        let r = self.db().fetch(hash)?;
        if r.is_none() {
            self.counters.fetch_misses.fetch_add(1, Ordering::Relaxed);
        }
        Ok(r)
    }
    fn sync(&mut self) -> Result<(), String> {
        // NuDB has no public flush; rippled's NuDBBackend::sync() is empty.
        // The only way to force a commit is close(), so do close + reopen.
        if let Some(db) = self.db.take() {
            db.close()?;
        }
        self.db = Some(storebench_native::NuDb::open(
            &self.dir,
            false,
            self.burst_bytes,
            self.block_size,
        )?);
        Ok(())
    }
    fn settle(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn close(mut self: Box<Self>) -> Result<(), String> {
        match self.db.take() {
            Some(db) => db.close(),
            None => Ok(()),
        }
    }
    fn info(&self) -> Value {
        json!({
            "backend": "nudb",
            "library": storebench_native::nudb_versions(),
            "key_bytes": 32,
            "block_size": self.block_size,
            "load_factor": 0.5,
            "burst_bytes": self.burst_bytes,
            "codec": "rippled nodeobjectCompress (inner-node formats 2/3, lz4 for the rest)",
            "counters": self.counters.json(),
        })
    }
}

// ----------------------------------------------------------------- RocksDB

/// Which `[node_db]` keys the RocksDB backend is opened with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RocksProfile {
    /// `type=RocksDB` + `path` only, as today's rippled code fills it in at
    /// node_size "large": cache_mb = 64 (SizedItem::HashNodeDbCache),
    /// filter_bits = 10 (node_size >= 2); everything else RocksDB defaults.
    Default,
    /// The RocksDB stanza rippled's example config shipped for years
    /// (`open_files=2000 filter_bits=12 cache_mb=256 file_size_mb=8
    /// file_size_mult=2`), which the backend upgrades to 8000 open files,
    /// 1024 MB block cache and 256 MB files unless `hard_set` is given.
    Classic,
}

impl RocksProfile {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "default" => Ok(Self::Default),
            "classic" => Ok(Self::Classic),
            _ => Err(format!("unknown rocks profile `{s}` (default|classic)")),
        }
    }
    #[cfg(feature = "rocksdb")]
    pub fn opts(self) -> storebench_native::RocksOpts {
        let mut o = storebench_native::RocksOpts::absent();
        match self {
            Self::Default => {
                o.cache_mb = 64;
                o.filter_bits = 10;
            }
            Self::Classic => {
                o.open_files = 2000;
                o.filter_bits = 12;
                o.cache_mb = 256;
                o.file_size_mb = 8;
                o.file_size_mult = 2;
            }
        }
        o
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Classic => "classic",
        }
    }
}

#[cfg(feature = "rocksdb")]
pub struct RocksBackend {
    db: Option<storebench_native::RocksDb>,
    profile: RocksProfile,
    pub counters: BackendCounters,
}

#[cfg(feature = "rocksdb")]
impl RocksBackend {
    pub fn open(dir: &Path, create: bool, profile: RocksProfile) -> Result<Self, String> {
        if create {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let db = storebench_native::RocksDb::open(dir, create, &profile.opts())?;
        Ok(Self {
            db: Some(db),
            profile,
            counters: BackendCounters::default(),
        })
    }
    fn db(&self) -> &storebench_native::RocksDb {
        self.db.as_ref().expect("rocksdb open")
    }
}

#[cfg(feature = "rocksdb")]
impl NodeBackend for RocksBackend {
    fn store_batch(&mut self, batch: &[NodeObject], sync: bool) -> Result<(), String> {
        let items: Vec<(&[u8; 32], u8, &[u8])> = batch
            .iter()
            .map(|(h, t, d)| (h, *t, d.as_slice()))
            .collect();
        self.db
            .as_mut()
            .expect("rocksdb open")
            .write_batch(&items, sync)?;
        self.counters
            .stored
            .fetch_add(batch.len() as u64, Ordering::Relaxed);
        self.counters.stored_payload_bytes.fetch_add(
            batch.iter().map(|(_, _, d)| d.len() as u64).sum(),
            Ordering::Relaxed,
        );
        Ok(())
    }
    fn fetch(&self, hash: &Hash) -> Result<Option<(u8, Vec<u8>)>, String> {
        self.counters.fetches.fetch_add(1, Ordering::Relaxed);
        let r = self.db().get(hash)?;
        if r.is_none() {
            self.counters.fetch_misses.fetch_add(1, Ordering::Relaxed);
        }
        Ok(r)
    }
    fn sync(&mut self) -> Result<(), String> {
        self.db.as_mut().expect("rocksdb open").sync_wal()
    }
    fn settle(&mut self) -> Result<(), String> {
        self.db.as_mut().expect("rocksdb open").flush_and_wait()
    }
    fn close(mut self: Box<Self>) -> Result<(), String> {
        match self.db.take() {
            Some(db) => db.close(),
            None => Ok(()),
        }
    }
    fn info(&self) -> Value {
        let db = self.db();
        let prop = |n: &str| db.property(n);
        json!({
            "backend": "rocksdb",
            "library": storebench_native::rocksdb_version(),
            "profile": self.profile.label(),
            "node_db_keys": format!("{:?}", self.profile.opts()),
            "effective_options": db.options_string(),
            "total_sst_files_size": prop("rocksdb.total-sst-files-size"),
            "live_sst_files_size": prop("rocksdb.live-sst-files-size"),
            "block_cache_usage": prop("rocksdb.block-cache-usage"),
            "table_readers_mem": prop("rocksdb.estimate-table-readers-mem"),
            "memtables_bytes": prop("rocksdb.cur-size-all-mem-tables"),
            "num_files_at_levels": (0..7).map(|l| prop(&format!("rocksdb.num-files-at-level{l}"))).collect::<Vec<_>>(),
            "counters": self.counters.json(),
        })
    }
}
