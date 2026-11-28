//! The three engines behind one interface.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use xrpl_crypto::sha512_half;
use xrpl_shamap::LedgerHeader;

use crate::backend::{NodeBackend, RocksProfile};
use crate::cache::NodeCache;
use crate::data::Change;
use crate::rtree::{LedgerIndex, RTree};
use crate::util::{Hash, Key, ZERO};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineKind {
    Flat,
    Nudb,
    Rocksdb,
}

impl EngineKind {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "flat" => Ok(Self::Flat),
            "nudb" => Ok(Self::Nudb),
            "rocksdb" => Ok(Self::Rocksdb),
            _ => Err(format!("unknown engine `{s}` (flat|nudb|rocksdb)")),
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Flat => "flat",
            Self::Nudb => "nudb",
            Self::Rocksdb => "rocksdb",
        }
    }
}

#[derive(Debug, Clone)]
pub struct EngineOpts {
    pub kind: EngineKind,
    pub db: PathBuf,
    /// Baselines: tree-node cache byte budget (0 = no byte limit).
    pub cache_bytes: u64,
    /// Baselines: tree-node cache item limit (0 = no item limit).
    pub cache_items: u64,
    pub rocks_profile: RocksProfile,
    pub nudb_burst_mb: u64,
    pub nudb_block_size: u64,
    /// fsync every ledger (flat: SyncMode::PerLedger, rocksdb: WriteOptions.sync).
    pub sync_per_ledger: bool,
    /// Flat: retained ledgers.
    pub flat_retention: u32,
    /// Flat: by-hash index mode (off|recent|full).
    pub flat_hash_index: String,
    /// Flat: checkpoint interval in ledgers.
    pub flat_checkpoint_every: u32,
    /// State-prefix smoke tests: roots cannot match any account_hash.
    pub no_verify: bool,
}

impl EngineOpts {
    pub fn json(&self) -> Value {
        json!({
            "engine": self.kind.label(),
            "db": self.db.to_string_lossy(),
            "cache_bytes": self.cache_bytes,
            "cache_items": self.cache_items,
            "rocks_profile": self.rocks_profile.label(),
            "nudb_burst_mb": self.nudb_burst_mb,
            "nudb_block_size": self.nudb_block_size,
            "sync_per_ledger": self.sync_per_ledger,
            "flat_retention": self.flat_retention,
            "flat_hash_index": self.flat_hash_index,
            "flat_checkpoint_every": self.flat_checkpoint_every,
            "no_verify": self.no_verify,
        })
    }
}

/// Format of the bytes `Engine::node_by_hash` returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeFormat {
    /// rippled node-object payload (`MIN\0`/`MLN\0` prefix), what rippled
    /// puts into a `TMGetObjectByHash` reply.
    Prefixed,
    /// rippled wire format (`TMLedgerNode.nodedata`).
    Wire,
}

pub trait Engine: Send + Sync {
    fn kind(&self) -> EngineKind;
    fn latest_seq(&self) -> u32;
    fn root(&self) -> Hash;
    fn root_at(&self, seq: u32) -> Option<Hash>;
    /// W1. Returns the state root and engine-specific counters.
    fn bulk_load(
        &mut self,
        seq: u32,
        header_raw: &[u8],
        sorted: Box<dyn Iterator<Item = (Key, Vec<u8>)> + Send + '_>,
    ) -> Result<(Hash, Value), String>;
    /// W2. One ledger = one batch. Returns the new state root.
    fn apply_ledger(
        &mut self,
        seq: u32,
        header_raw: &[u8],
        changes: &[Change],
    ) -> Result<Hash, String>;
    fn get(&self, key: &Key) -> Result<Option<Vec<u8>>, String>;
    fn succ(&self, key: &Key, limit: Option<&Key>) -> Result<Option<Key>, String>;
    /// Wire-format node at `SHAMapNodeID(depth, path)` of ledger `seq`.
    fn node_by_id(&self, seq: u32, depth: u8, path: &Key) -> Result<Option<Vec<u8>>, String>;
    fn node_by_hash(&self, hash: &Hash) -> Result<Option<Vec<u8>>, String>;
    fn node_by_hash_format(&self) -> NodeFormat;
    /// W6: prove the latest root from what is on disk. Returns it.
    fn verify_latest(&self) -> Result<Hash, String>;
    /// Make everything durable (the "one final sync").
    fn sync(&mut self) -> Result<(), String>;
    /// Let background work finish (RocksDB flush + compaction).
    fn settle(&mut self) -> Result<(), String>;
    /// Flat only: write a tree checkpoint if the latest ledger has none.
    /// Returns whether one was written.
    fn checkpoint(&mut self) -> Result<bool, String> {
        Ok(false)
    }
    fn close(self: Box<Self>) -> Result<(), String>;
    fn stats(&self) -> Value;
    /// Flat only: tree_ram_bytes + index_ram_bytes.
    fn index_ram_bytes(&self) -> Option<u64>;
}

pub fn open_engine(opts: &EngineOpts, create: bool) -> Result<Box<dyn Engine>, String> {
    match opts.kind {
        EngineKind::Flat => {
            #[cfg(feature = "flat")]
            {
                Ok(Box::new(crate::flat::FlatEngine::open(opts, create)?))
            }
            #[cfg(not(feature = "flat"))]
            {
                Err("built without the `flat` feature".to_owned())
            }
        }
        EngineKind::Nudb | EngineKind::Rocksdb => Ok(Box::new(BaselineEngine::open(opts, create)?)),
    }
}

fn open_backend(opts: &EngineOpts, create: bool) -> Result<Box<dyn NodeBackend>, String> {
    let dir = opts.db.join("nodestore");
    match opts.kind {
        EngineKind::Nudb => {
            #[cfg(feature = "nudb")]
            {
                Ok(Box::new(crate::backend::NudbBackend::open(
                    &dir,
                    create,
                    opts.nudb_burst_mb,
                    opts.nudb_block_size,
                )?))
            }
            #[cfg(not(feature = "nudb"))]
            {
                let _ = (dir, create);
                Err("built without the `nudb` feature".to_owned())
            }
        }
        EngineKind::Rocksdb => {
            #[cfg(feature = "rocksdb")]
            {
                Ok(Box::new(crate::backend::RocksBackend::open(
                    &dir,
                    create,
                    opts.rocks_profile,
                )?))
            }
            #[cfg(not(feature = "rocksdb"))]
            {
                let _ = (dir, create);
                Err("built without the `rocksdb` feature".to_owned())
            }
        }
        EngineKind::Flat => Err("flat is not a node-store backend".to_owned()),
    }
}

/// rippled's layout on NuDB or RocksDB.
pub struct BaselineEngine {
    kind: EngineKind,
    tree: RTree,
    index: LedgerIndex,
    index_file: File,
    sync_per_ledger: bool,
    no_verify: bool,
}

const INDEX_FILE: &str = "ledgers.tsv";

impl BaselineEngine {
    pub fn open(opts: &EngineOpts, create: bool) -> Result<Self, String> {
        if create {
            std::fs::create_dir_all(&opts.db).map_err(|e| e.to_string())?;
        }
        let index_path = opts.db.join(INDEX_FILE);
        let index = match std::fs::read_to_string(&index_path) {
            Ok(text) => LedgerIndex::parse(&text)?,
            Err(_) if create => LedgerIndex::default(),
            Err(e) => return Err(format!("{}: {e}", index_path.display())),
        };
        let backend = open_backend(opts, create)?;
        let cache = NodeCache::new(opts.cache_bytes, opts.cache_items);
        let root = index.latest().map_or(ZERO, |(_, _, a)| a);
        let index_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&index_path)
            .map_err(|e| e.to_string())?;
        Ok(Self {
            kind: opts.kind,
            tree: RTree::new(backend, cache, root),
            index,
            index_file,
            sync_per_ledger: opts.sync_per_ledger,
            no_verify: opts.no_verify,
        })
    }

    fn record(&mut self, seq: u32, ledger_hash: Hash, account_hash: Hash) -> Result<(), String> {
        self.index.ledgers.insert(seq, (ledger_hash, account_hash));
        self.index_file
            .write_all(LedgerIndex::line(seq, &ledger_hash, &account_hash).as_bytes())
            .map_err(|e| e.to_string())?;
        if self.sync_per_ledger {
            self.index_file.sync_data().map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

fn ledger_hash_of(header_raw: &[u8]) -> Result<Hash, String> {
    Ok(LedgerHeader::decode_raw(header_raw, false)
        .map_err(|e| e.to_string())?
        .hash)
}

impl Engine for BaselineEngine {
    fn kind(&self) -> EngineKind {
        self.kind
    }
    fn latest_seq(&self) -> u32 {
        self.index.latest().map_or(0, |(s, _, _)| s)
    }
    fn root(&self) -> Hash {
        self.tree.root
    }
    fn root_at(&self, seq: u32) -> Option<Hash> {
        self.index.ledgers.get(&seq).map(|(_, a)| *a)
    }
    fn bulk_load(
        &mut self,
        seq: u32,
        header_raw: &[u8],
        sorted: Box<dyn Iterator<Item = (Key, Vec<u8>)> + Send + '_>,
    ) -> Result<(Hash, Value), String> {
        let (root, s) = self.tree.bulk_build(sorted, 1024)?;
        let lh = ledger_hash_of(header_raw)?;
        self.tree.store_header(&lh, header_raw)?;
        self.record(seq, lh, root)?;
        Ok((
            root,
            json!({
                "objects": s.objects,
                "object_bytes": s.object_bytes,
                "inner_nodes": s.inner_nodes,
                "leaf_nodes": s.leaf_nodes,
                "node_payload_bytes": s.payload_bytes,
                "max_leaf_depth": s.max_leaf_depth,
            }),
        ))
    }
    fn apply_ledger(
        &mut self,
        seq: u32,
        header_raw: &[u8],
        changes: &[Change],
    ) -> Result<Hash, String> {
        let lh = ledger_hash_of(header_raw)?;
        let out = self
            .tree
            .apply_ledger(&lh, header_raw, changes, self.sync_per_ledger)?;
        if out.deletes_of_missing_keys > 0 {
            return Err(format!(
                "ledger {seq}: {} deleted keys were not in the tree",
                out.deletes_of_missing_keys
            ));
        }
        self.record(seq, lh, out.root)?;
        Ok(out.root)
    }
    fn get(&self, key: &Key) -> Result<Option<Vec<u8>>, String> {
        self.tree.get_at(&self.tree.root, key)
    }
    fn succ(&self, key: &Key, limit: Option<&Key>) -> Result<Option<Key>, String> {
        self.tree.succ_at(&self.tree.root, key, limit)
    }
    fn node_by_id(&self, seq: u32, depth: u8, path: &Key) -> Result<Option<Vec<u8>>, String> {
        match self.root_at(seq) {
            Some(root) => self.tree.node_by_id(&root, depth, path),
            None => Ok(None),
        }
    }
    fn node_by_hash(&self, hash: &Hash) -> Result<Option<Vec<u8>>, String> {
        self.tree.object_by_hash(hash)
    }
    fn node_by_hash_format(&self) -> NodeFormat {
        NodeFormat::Prefixed
    }
    fn verify_latest(&self) -> Result<Hash, String> {
        // rippled start-up: latest ledger hash from the ledger index, header
        // object from the node store, then the state root node by hash.
        let (seq, ledger_hash, account_hash) = self.index.latest().ok_or("no ledger recorded")?;
        let raw = self
            .tree
            .fetch_header(&ledger_hash)?
            .ok_or("ledger header object missing from the node store")?;
        let h = LedgerHeader::decode_raw(&raw, false).map_err(|e| e.to_string())?;
        if h.hash != ledger_hash || h.ledger_seq != seq {
            return Err("stored ledger header does not hash to its key".to_owned());
        }
        if !self.no_verify && h.account_hash != account_hash {
            return Err("ledger index and header disagree on account_hash".to_owned());
        }
        if account_hash == ZERO {
            return Ok(ZERO);
        }
        let payload = self
            .tree
            .object_by_hash(&account_hash)?
            .ok_or("state root node missing from the node store")?;
        if sha512_half(&payload) != account_hash {
            return Err("state root node does not hash to account_hash".to_owned());
        }
        Ok(account_hash)
    }
    fn sync(&mut self) -> Result<(), String> {
        self.index_file.sync_data().map_err(|e| e.to_string())?;
        self.tree.backend_mut().sync()
    }
    fn settle(&mut self) -> Result<(), String> {
        self.tree.backend_mut().settle()
    }
    fn close(self: Box<Self>) -> Result<(), String> {
        self.tree.close()
    }
    fn stats(&self) -> Value {
        let mut v = self.tree.stats_json();
        v["ledgers_recorded"] = json!(self.index.ledgers.len());
        v
    }
    fn index_ram_bytes(&self) -> Option<u64> {
        None
    }
}

/// Removes a database directory created by this harness (only paths that
/// contain a `storebench` marker file are ever removed).
pub fn wipe_db(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    if !dir.join(".storebench-db").exists() {
        return Err(format!(
            "{} exists and was not created by storebench; refusing to delete it",
            dir.display()
        ));
    }
    std::fs::remove_dir_all(dir).map_err(|e| e.to_string())
}

pub fn mark_db(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(".storebench-db"), b"created by storebench\n")
        .map_err(|e| e.to_string())
}
