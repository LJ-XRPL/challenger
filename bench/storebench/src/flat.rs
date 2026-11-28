//! Adapter for the flat state engine (`crates/xrpl-bonneville`).
//!
//! Integration notes (from the engine's A-READY hand-off):
//! * a 118-byte header makes the engine itself check the computed root against
//!   the header's `account_hash` and refuse to commit on a mismatch
//!   (`RootMismatch`); the adapter turns that into the mismatching root so the
//!   harness reports it like any other engine's mismatch;
//! * with `--no-verify` (state-prefix smoke tests) the header is passed with
//!   one extra byte, which the engine stores opaquely without checking;
//! * `checkpoint_every` is left at the engine default (1000) unless overridden,
//!   so a 1000-ledger replay contains exactly one synchronous checkpoint.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use xrpl_bonneville::{FlatState, FlatStateConfig, FlatStateError, HashIndexMode, NodeId, SyncMode};

use crate::data::Change;
use crate::engine::{Engine, EngineKind, EngineOpts, NodeFormat};
use crate::util::{Hash, Key};

pub struct FlatEngine {
    st: FlatState,
    no_verify: bool,
}

fn err(e: FlatStateError) -> String {
    e.to_string()
}

impl FlatEngine {
    pub fn open(opts: &EngineOpts, create: bool) -> Result<Self, String> {
        let mut cfg = FlatStateConfig::new(opts.db.join("flat"));
        cfg.retention = opts.flat_retention;
        cfg.sync = if opts.sync_per_ledger {
            SyncMode::PerLedger
        } else {
            SyncMode::Never
        };
        cfg.hash_index = match opts.flat_hash_index.as_str() {
            "off" => HashIndexMode::Off,
            "recent" => HashIndexMode::Recent,
            "full" => HashIndexMode::Full,
            other => return Err(format!("bad --flat-hash-index `{other}`")),
        };
        cfg.checkpoint_every = opts.flat_checkpoint_every;
        let st = if create {
            FlatState::create(cfg).map_err(err)?
        } else {
            FlatState::open(cfg).map_err(err)?
        };
        Ok(Self {
            st,
            no_verify: opts.no_verify,
        })
    }

    fn header<'a>(&self, raw: &'a [u8], buf: &'a mut Vec<u8>) -> &'a [u8] {
        if self.no_verify {
            buf.extend_from_slice(raw);
            buf.push(0);
            buf
        } else {
            raw
        }
    }
}

impl Engine for FlatEngine {
    fn kind(&self) -> EngineKind {
        EngineKind::Flat
    }
    fn latest_seq(&self) -> u32 {
        self.st.latest_seq()
    }
    fn root(&self) -> Hash {
        self.st.root_hash()
    }
    fn root_at(&self, seq: u32) -> Option<Hash> {
        self.st.root_at(seq)
    }
    fn bulk_load(
        &mut self,
        seq: u32,
        header_raw: &[u8],
        sorted: Box<dyn Iterator<Item = (Key, Vec<u8>)> + Send + '_>,
    ) -> Result<(Hash, Value), String> {
        let objects = Arc::new(AtomicU64::new(0));
        let bytes = Arc::new(AtomicU64::new(0));
        let (o2, b2) = (objects.clone(), bytes.clone());
        let counted = sorted.inspect(move |(_, v)| {
            o2.fetch_add(1, Ordering::Relaxed);
            b2.fetch_add(v.len() as u64, Ordering::Relaxed);
        });
        let mut buf = Vec::new();
        let hdr = self.header(header_raw, &mut buf).to_vec();
        let root = match self.st.bulk_load(seq, &hdr, counted) {
            Ok(r) => r,
            Err(FlatStateError::RootMismatch { actual, .. }) => actual,
            Err(e) => return Err(err(e)),
        };
        let s = self.st.stats();
        Ok((
            root,
            json!({
                "objects": objects.load(Ordering::Relaxed),
                "object_bytes": bytes.load(Ordering::Relaxed),
                "inner_nodes": s.inner_nodes,
                "leaf_nodes": s.objects,
            }),
        ))
    }
    fn apply_ledger(
        &mut self,
        seq: u32,
        header_raw: &[u8],
        changes: &[Change],
    ) -> Result<Hash, String> {
        let mut buf = Vec::new();
        let hdr = self.header(header_raw, &mut buf).to_vec();
        match self.st.apply_ledger(seq, &hdr, changes) {
            Ok(r) => Ok(r),
            // Not committed by the engine; surfaced as a root mismatch.
            Err(FlatStateError::RootMismatch { actual, .. }) => Ok(actual),
            Err(e) => Err(err(e)),
        }
    }
    fn get(&self, key: &Key) -> Result<Option<Vec<u8>>, String> {
        self.st.get(key).map_err(err)
    }
    fn succ(&self, key: &Key, limit: Option<&Key>) -> Result<Option<Key>, String> {
        self.st.try_succ(key, limit).map_err(err)
    }
    fn node_by_id(&self, seq: u32, depth: u8, path: &Key) -> Result<Option<Vec<u8>>, String> {
        self.st
            .node_by_id(seq, &NodeId::new(depth, path))
            .map_err(err)
    }
    fn node_by_hash(&self, hash: &Hash) -> Result<Option<Vec<u8>>, String> {
        self.st.node_by_hash(hash).map_err(err)
    }
    fn node_by_hash_format(&self) -> NodeFormat {
        NodeFormat::Wire
    }
    fn verify_latest(&self) -> Result<Hash, String> {
        // FlatState::open already verified the recovered root against the
        // stored header; re-check it here against the header it kept.
        let root = self.st.root_hash();
        if let Some(h) = self.st.header_at(self.st.latest_seq()) {
            if h.len() == 118 && h[76..108] != root {
                return Err(
                    "recovered root differs from the stored header's account_hash".to_owned(),
                );
            }
        }
        Ok(root)
    }
    fn sync(&mut self) -> Result<(), String> {
        self.st.sync().map_err(err)
    }
    fn settle(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn checkpoint(&mut self) -> Result<bool, String> {
        let latest = self.st.latest_seq();
        if self.st.detail().checkpoint_seq == Some(latest) {
            return Ok(false);
        }
        self.st.checkpoint().map_err(err)?;
        Ok(true)
    }
    fn close(self: Box<Self>) -> Result<(), String> {
        Ok(())
    }
    fn stats(&self) -> Value {
        let s = self.st.stats();
        let d = self.st.detail();
        let r = self.st.recovery_report();
        json!({
            "flat_stats": {
                "objects": s.objects,
                "inner_nodes": s.inner_nodes,
                "tree_ram_bytes": s.tree_ram_bytes,
                "index_ram_bytes": s.index_ram_bytes,
                "disk_bytes": s.disk_bytes,
                "live_bytes": s.live_bytes,
                "retained_ledgers": s.retained_ledgers,
            },
            "flat_detail": {
                "arena_leaf_entries": d.arena_leaf_entries,
                "arena_inner_nodes": d.arena_inner_nodes,
                "hash_index_entries": d.hash_index_entries,
                "segments": d.segments,
                "log_bytes": d.log_bytes,
                "tombstone_bytes": d.tombstone_bytes,
                "journal_bytes": d.journal_bytes,
                "checkpoint_bytes": d.checkpoint_bytes,
                "checkpoint_seq": d.checkpoint_seq,
            },
            "recovery_report": {
                "checkpoint_seq": r.checkpoint_seq,
                "replayed_ledgers": r.replayed_ledgers,
                "discarded_ledgers": r.discarded_ledgers,
                "rebuilt_from_log": r.rebuilt_from_log,
                "restored_ledgers": r.restored_ledgers,
            },
            "rayon_threads": rayon::current_num_threads(),
        })
    }
    fn index_ram_bytes(&self) -> Option<u64> {
        let s = self.st.stats();
        Some(s.tree_ram_bytes + s.index_ram_bytes)
    }
}
