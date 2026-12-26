//! `FlatState`: the store itself (create, reads, `apply_ledger`, `bulk_load`,
//! version retention). Restart lives in `recover.rs`, snapshots in
//! `checkpoint.rs`, segment compaction in `compact.rs`.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use rayon::prelude::*;
use xrpl_shamap::{compute_leaf_hash, SHAMapKind};

use crate::arena::{Arena, ArenaSnapshot, Slot, NIL};
use crate::checkpoint::CHECKPOINT_FILE;
use crate::error::FlatStateError;
use crate::hashindex::{HashIndex, Indexed};
use crate::journal::{
    sync_dir, Entry, Journal, JOURNAL_FILE, KIND_BASE, KIND_BULK_START, KIND_LEDGER,
};
use crate::log::{
    encode_record, list_segment_files, padded_len, Loc, Log, SegmentTable, FLAG_TOMBSTONE,
    MAX_BLOB_LEN, MAX_SEGMENT_BYTES, SEG_HEADER_LEN,
};
use crate::tree::{Built, BulkBuilder, LeafOp, UpdateOut};
use crate::util::{mask_key, remove_if_exists};
use crate::{
    FlatStateConfig, FlatStats, Hash, HashIndexMode, Key, NodeId, RecoveryReport, SyncMode,
};

/// Batches at least this large are resolved and hashed on the rayon pool.
const PAR_MIN_OPS: usize = 16;
/// Minimum work items per rayon task when resolving hits and hashing leaves.
const PAR_OPS_MIN_LEN: usize = 4;
/// Bulk load: records hashed per parallel batch.
const BULK_BATCH: usize = 1 << 15;
/// Bulk load: blob bytes per parallel batch.
const BULK_BATCH_BYTES: usize = 32 << 20;
/// Bulk load: bytes buffered before a write to the segment file.
const BULK_WRITE_BUF: usize = 8 << 20;
/// Largest ledger header blob stored in the journal.
const MAX_HEADER_LEN: usize = 4096;

pub(crate) const ZERO_HASH: Hash = [0u8; 32];

/// Where the walk towards a key ends: `(leaf, that leaf's key, its record location)`.
pub(crate) type Hit = (u32, Key, Loc);

/// One retained ledger version of the tree.
pub(crate) struct Version {
    pub seq: u32,
    /// Root inner node (`NIL` when the ledger has no state objects).
    pub root: u32,
    pub root_hash: Hash,
    pub objects: u64,
    pub inner_nodes: u64,
    pub header: Vec<u8>,
    /// Nodes referenced by the previous retained version but not by this one.
    /// They are freed when that previous version leaves the retention window.
    pub garbage_inner: Vec<u32>,
    pub garbage_leaf: Vec<u32>,
    /// Nodes created by this ledger that are in the by-hash index
    /// ([`HashIndexMode::Recent`] only).
    pub created_inner: Vec<u32>,
    pub created_leaf: Vec<u32>,
}

/// Immutable, lock-free point-in-time snapshot of a retained Bonneville ledger version.
///
/// Holds `Arc`-owned copy-on-write arena pages and `Arc<SegmentHandle>` file references so
/// concurrent readers never acquire `Mutex<FlatState>` and remain completely isolated from
/// subsequent ledger commits and segment compaction.
pub struct StateSnapshot {
    seq: u32,
    root: u32,
    root_hash: Hash,
    header: Arc<[u8]>,
    arena: Arc<ArenaSnapshot>,
    segments: Arc<SegmentTable>,
}

impl std::fmt::Debug for StateSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateSnapshot")
            .field("seq", &self.seq)
            .field("root_hash", &self.root_hash)
            .finish_non_exhaustive()
    }
}

impl StateSnapshot {
    /// Ledger sequence of this snapshot.
    #[must_use]
    pub const fn seq(&self) -> u32 {
        self.seq
    }

    /// Canonical SHAMap state root hash of this snapshot.
    #[must_use]
    pub const fn root_hash(&self) -> Hash {
        self.root_hash
    }

    /// Raw ledger header bytes stored for this snapshot.
    #[must_use]
    pub fn header(&self) -> &[u8] {
        &self.header
    }

    /// Pure-RAM index lookup returning the immutable disk location token (`u64`) for `key`,
    /// or `None` if no leaf exists at `key`'s path. Callers can sort batch lookups by this
    /// token before calling [`StateSnapshot::get_arc_by_loc`] to turn random NVMe reads into
    /// monotonic sequential reads.
    #[must_use]
    pub fn find_loc(&self, key: &Key) -> Option<u64> {
        self.arena
            .find_leaf(self.root, key)
            .map(|leaf| self.arena.leaf_loc(leaf).0)
    }

    /// Reads the immutable record at `loc` (previously obtained from [`StateSnapshot::find_loc`]
    /// on this snapshot), verifies `rec.key == *key`, and returns a zero-copy `Arc<[u8]>`.
    pub fn get_arc_by_loc(&self, key: &Key, loc: u64) -> Result<Option<Arc<[u8]>>, FlatStateError> {
        let rec = self.segments.read_cached_or_disk(Loc(loc))?;
        if rec.key != *key {
            return Ok(None);
        }
        if rec.is_tombstone() {
            return Err(FlatStateError::corrupt("tree leaf points at a tombstone"));
        }
        Ok(Some(Arc::clone(&rec.blob)))
    }

    /// Coalesced zero-copy batch read for `(orig_idx, key, loc)` tuples sorted by `loc`
    /// ascending (each `loc` obtained from [`StateSnapshot::find_loc`] on this snapshot).
    /// Nearby uncached records in the same segment are read in a single sequential `pread`
    /// window (up to 256 KiB) with full CRC32C and key verification.
    pub fn visit_sorted_locs<F>(
        &self,
        sorted_locs: &[(usize, Key, u64)],
        on_blob: F,
    ) -> Result<(), FlatStateError>
    where
        F: FnMut(usize, Key, &[u8]) -> Result<(), FlatStateError>,
    {
        self.segments.visit_coalesced_locs(sorted_locs, on_blob)
    }

    /// Lock-free point lookup of `key` in this immutable snapshot (served from the
    /// sharded hot-record cache on hit, or `pread` + CRC32C on miss).
    pub fn get(&self, key: &Key) -> Result<Option<Vec<u8>>, FlatStateError> {
        let Some(leaf) = self.arena.find_leaf(self.root, key) else {
            return Ok(None);
        };
        let rec = self
            .segments
            .read_cached_or_disk(self.arena.leaf_loc(leaf))?;
        if rec.key != *key {
            return Ok(None);
        }
        if rec.is_tombstone() {
            return Err(FlatStateError::corrupt("tree leaf points at a tombstone"));
        }
        Ok(Some(rec.blob.to_vec()))
    }

    /// Pure-RAM cache-only lookup of `key`.
    ///
    /// Returns `Some(Ok(Some(blob)))` on cache hit, `Some(Ok(None))` when `key` is
    /// absent (without touching disk), or `None` when the leaf's record is not cached
    /// and requires a blocking `pread` via [`StateSnapshot::get`].
    pub fn get_cached(&self, key: &Key) -> Option<Result<Option<Arc<[u8]>>, FlatStateError>> {
        self.get_cached_with_loc(key)
            .map(|res| res.map(|opt| opt.map(|(_, blob)| blob)))
    }

    /// Pure-RAM cache-only lookup of `key` that also returns the immutable record location
    /// token (`u64`) for downstream decoded-object caching without invalidation.
    #[allow(clippy::type_complexity)]
    pub fn get_cached_with_loc(
        &self,
        key: &Key,
    ) -> Option<Result<Option<(u64, Arc<[u8]>)>, FlatStateError>> {
        let Some(leaf) = self.arena.find_leaf(self.root, key) else {
            return Some(Ok(None));
        };
        let loc = self.arena.leaf_loc(leaf);
        let rec = self.segments.get_cached(loc)?;
        if rec.key != *key {
            return Some(Ok(None));
        }
        if rec.is_tombstone() {
            return Some(Err(FlatStateError::corrupt(
                "tree leaf points at a tombstone",
            )));
        }
        Some(Ok(Some((loc.0, Arc::clone(&rec.blob)))))
    }

    /// Lock-free successor lookup (`ReadView::succ`): smallest key strictly greater than
    /// `key` and (when `limit` is given) strictly less than `limit`.
    pub fn succ(&self, key: &Key, limit: Option<&Key>) -> Result<Option<Key>, FlatStateError> {
        self.arena.succ(self.root, key, limit, |leaf| {
            Ok(self
                .segments
                .read_cached_or_disk(self.arena.leaf_loc(leaf))?
                .key)
        })
    }

    /// Pure-RAM cache-only successor lookup. Returns `None` if any leaf key required to
    /// answer the query is not yet in the hot-record cache.
    pub fn succ_cached(
        &self,
        key: &Key,
        limit: Option<&Key>,
    ) -> Option<Result<Option<Key>, FlatStateError>> {
        match self.arena.succ(self.root, key, limit, |leaf| {
            self.segments
                .get_cached(self.arena.leaf_loc(leaf))
                .map(|r| r.key)
                .ok_or(())
        }) {
            Ok(res) => Some(Ok(res)),
            Err(()) => None,
        }
    }

    /// Visits every leaf `(key, blob)` in ascending key order.
    pub fn visit_leaves(
        &self,
        mut f: impl FnMut(Key, Vec<u8>) -> Result<(), FlatStateError>,
    ) -> Result<(), FlatStateError> {
        self.arena.visit_leaves(self.root, |leaf| {
            let rec = self.segments.read(self.arena.leaf_loc(leaf))?;
            if rec.is_tombstone() {
                return Err(FlatStateError::corrupt("tree leaf points at a tombstone"));
            }
            let key = rec.key;
            f(key, rec.into_blob())
        })
    }

    /// Returns up to `limit` `(key, blob)` entries strictly after `marker` (or from the
    /// start of the tree when `marker` is `None`), plus a boolean indicating whether
    /// additional entries follow.
    #[allow(clippy::type_complexity)]
    pub fn iter_leaves_after(
        &self,
        marker: Option<&Key>,
        limit: usize,
    ) -> Result<(Vec<(Key, Vec<u8>)>, bool), FlatStateError> {
        if self.root == NIL || limit == 0 {
            return Ok((Vec::new(), false));
        }
        let mut entries = Vec::with_capacity(limit.min(256));
        let mut cursor = if let Some(m) = marker {
            self.succ(m, None)?
        } else {
            let zero = [0u8; 32];
            if let Some(blob) = self.get(&zero)? {
                entries.push((zero, blob));
                if entries.len() == limit {
                    let has_more = self.succ(&zero, None)?.is_some();
                    return Ok((entries, has_more));
                }
            }
            self.succ(&zero, None)?
        };
        while let Some(key) = cursor {
            if entries.len() == limit {
                return Ok((entries, true));
            }
            let blob = self
                .get(&key)?
                .ok_or_else(|| FlatStateError::corrupt("succ returned missing leaf"))?;
            entries.push((key, blob));
            cursor = self.succ(&key, None)?;
        }
        Ok((entries, false))
    }

    /// Pure-RAM cache-only variant of [`StateSnapshot::iter_leaves_after`].
    /// Returns `None` on the first cache miss so the caller can fall back to a blocking pool.
    #[allow(clippy::type_complexity)]
    pub fn iter_leaves_after_cached(
        &self,
        marker: Option<&Key>,
        limit: usize,
    ) -> Option<Result<(Vec<(Key, Arc<[u8]>)>, bool), FlatStateError>> {
        if self.root == NIL || limit == 0 {
            return Some(Ok((Vec::new(), false)));
        }
        let mut entries = Vec::with_capacity(limit.min(256));
        let mut cursor = if let Some(m) = marker {
            match self.succ_cached(m, None)? {
                Ok(k) => k,
                Err(e) => return Some(Err(e)),
            }
        } else {
            let zero = [0u8; 32];
            match self.get_cached(&zero)? {
                Ok(Some(blob)) => {
                    entries.push((zero, blob));
                    if entries.len() == limit {
                        let has_more = match self.succ_cached(&zero, None)? {
                            Ok(opt) => opt.is_some(),
                            Err(e) => return Some(Err(e)),
                        };
                        return Some(Ok((entries, has_more)));
                    }
                }
                Ok(None) => {}
                Err(e) => return Some(Err(e)),
            }
            match self.succ_cached(&zero, None)? {
                Ok(k) => k,
                Err(e) => return Some(Err(e)),
            }
        };
        while let Some(key) = cursor {
            if entries.len() == limit {
                return Some(Ok((entries, true)));
            }
            let blob = match self.get_cached(&key)? {
                Ok(Some(b)) => b,
                Ok(None) => {
                    return Some(Err(FlatStateError::corrupt(
                        "succ_cached returned missing leaf",
                    )));
                }
                Err(e) => return Some(Err(e)),
            };
            entries.push((key, blob));
            cursor = match self.succ_cached(&key, None)? {
                Ok(k) => k,
                Err(e) => return Some(Err(e)),
            };
        }
        Some(Ok((entries, false)))
    }
}

/// Shared concurrent by-hash lookup state kept in sync with [`FlatState`].
pub(crate) struct NodeLookupInner {
    pub(crate) mode: HashIndexMode,
    pub(crate) index: HashIndex,
    pub(crate) arena: Arc<ArenaSnapshot>,
    pub(crate) segments: Arc<SegmentTable>,
    pub(crate) latest_snapshot: Option<Arc<StateSnapshot>>,
}

/// Concurrent handle for by-hash SHAMap node lookups (`MIN\0` / `MLN\0` and wire format)
/// that never acquires `Mutex<FlatState>`.
///
/// Multiple reader threads run in parallel under a brief shared read lock over the
/// in-RAM index and CoW arena snapshot, releasing the lock before any cached or disk
/// record read. Stays consistent across [`FlatState::apply_ledger`],
/// [`FlatState::bulk_load`], and [`FlatState::commit_compaction`].
#[derive(Clone)]
pub struct NodeLookupHandle {
    inner: Arc<RwLock<NodeLookupInner>>,
}

impl std::fmt::Debug for NodeLookupHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeLookupHandle").finish_non_exhaustive()
    }
}

impl NodeLookupHandle {
    /// Returns the cached immutable [`StateSnapshot`] of the latest committed ledger
    /// in O(1) without acquiring `Mutex<FlatState>` or cloning slab chunk tables.
    #[must_use]
    pub fn latest_snapshot(&self) -> Option<Arc<StateSnapshot>> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.latest_snapshot.as_ref().map(Arc::clone)
    }

    /// Serves a tree node by its hash in `rippled` wire format (same as
    /// [`FlatState::node_by_hash`]).
    pub fn node_by_hash(&self, hash: &Hash) -> Result<Option<Vec<u8>>, FlatStateError> {
        if *hash == ZERO_HASH {
            return Ok(None);
        }
        let (loc, segments) = {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            if guard.mode == HashIndexMode::Off {
                return Ok(None);
            }
            match guard.index.find_in_snapshot(&guard.arena, hash) {
                None => return Ok(None),
                Some(Indexed::Inner(n)) => return Ok(Some(guard.arena.inner_wire(n))),
                Some(Indexed::Leaf(l)) => (guard.arena.leaf_loc(l), Arc::clone(&guard.segments)),
            }
        };
        let rec = segments.read_cached_or_disk(loc)?;
        if rec.is_tombstone() {
            return Err(FlatStateError::corrupt("tree leaf points at a tombstone"));
        }
        let mut out = Vec::with_capacity(rec.blob.len() + 33);
        out.extend_from_slice(&rec.blob);
        out.extend_from_slice(&rec.key);
        out.push(xrpl_shamap::WIRE_TYPE_ACCOUNT_STATE);
        Ok(Some(out))
    }

    /// Serves a tree node by its hash in `NodeStore`-prefixed format
    /// (`MIN\0` + 512 bytes for inner nodes, `MLN\0` + `blob || key` for state leaves).
    /// Which nodes can be found depends on [`HashIndexMode`]; unknown hashes return `Ok(None)`.
    pub fn node_by_hash_prefixed(&self, hash: &Hash) -> Result<Option<Vec<u8>>, FlatStateError> {
        if *hash == ZERO_HASH {
            return Ok(None);
        }
        let (loc, segments) = {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            if guard.mode == HashIndexMode::Off {
                return Ok(None);
            }
            match guard.index.find_in_snapshot(&guard.arena, hash) {
                None => return Ok(None),
                Some(Indexed::Inner(n)) => {
                    let children = guard.arena.child_hashes(n);
                    let mut out = Vec::with_capacity(4 + 16 * 32);
                    out.extend_from_slice(b"MIN\0");
                    for h in &children {
                        out.extend_from_slice(h);
                    }
                    return Ok(Some(out));
                }
                Some(Indexed::Leaf(l)) => (guard.arena.leaf_loc(l), Arc::clone(&guard.segments)),
            }
        };
        let rec = segments.read_cached_or_disk(loc)?;
        if rec.is_tombstone() {
            return Err(FlatStateError::corrupt("tree leaf points at a tombstone"));
        }
        let mut out = Vec::with_capacity(4 + rec.blob.len() + 32);
        out.extend_from_slice(b"MLN\0");
        out.extend_from_slice(&rec.blob);
        out.extend_from_slice(&rec.key);
        Ok(Some(out))
    }
}

/// Flat state store: append-only object log + in-RAM SHAMap-shaped hash tree.
///
/// See the crate documentation for the data layout and guarantees. Reads take
/// `&self` and may run from any number of threads at once; writes take
/// `&mut self`.
pub struct FlatState {
    pub(crate) cfg: FlatStateConfig,
    pub(crate) arena: Arena,
    /// Retained versions, oldest first.
    pub(crate) versions: VecDeque<Version>,
    pub(crate) log: Log,
    pub(crate) journal: Journal,
    pub(crate) lookup: Arc<RwLock<NodeLookupInner>>,
    pub(crate) since_sync: u32,
    pub(crate) since_checkpoint: u32,
    pub(crate) commit_epoch: u64,
    pub(crate) checkpoint_seq: Option<u32>,
    pub(crate) checkpoint_epoch: Option<u64>,
    pub(crate) checkpoint_bytes: u64,
    pub(crate) compaction_gen: u64,
    pub(crate) compaction_commit_in_flight: Arc<AtomicBool>,
    pub(crate) pending_undo_remap: std::collections::HashMap<Loc, Loc>,
    pub(crate) pending_ranges_stale: bool,
    pub(crate) recovery: RecoveryReport,
    /// Exclusive advisory lock on the directory, held for the store's lifetime.
    _lock: File,
}

/// Name of the lock file inside the store directory.
const LOCK_FILE: &str = "LOCK";

/// Takes the exclusive advisory lock of the store directory. `open` repairs
/// what it finds (it truncates torn tails and deletes unreferenced segment
/// files), so two instances on one directory would destroy each other's data.
pub(crate) fn lock_dir(dir: &Path) -> Result<File, FlatStateError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(LOCK_FILE))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(FlatStateError::Locked(dir.to_path_buf())),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// `account_hash` and sequence carried by a `rippled` ledger header:
/// raw 118-byte, 122-byte `LWR\0`-prefixed, or 150-byte hashed form.
/// Other lengths are stored opaquely and not checked.
pub(crate) fn parse_header(header_raw: &[u8]) -> Option<(u32, Hash)> {
    let body = if header_raw.len() == xrpl_shamap::LEDGER_HEADER_PREFIXED_LEN
        && header_raw.starts_with(b"LWR\0")
    {
        &header_raw[4..]
    } else if header_raw.len() == xrpl_shamap::LEDGER_HEADER_RAW_LEN
        || header_raw.len() == xrpl_shamap::LEDGER_HEADER_HASHED_LEN
    {
        header_raw
    } else {
        return None;
    };
    let seq = u32::from_be_bytes(body[0..4].try_into().expect("4 bytes"));
    let account_hash: Hash = body[76..108].try_into().expect("32 bytes");
    Some((seq, account_hash))
}

fn check_header(seq: u32, header_raw: &[u8]) -> Result<Option<Hash>, FlatStateError> {
    if header_raw.len() > MAX_HEADER_LEN {
        return Err(FlatStateError::invalid(format!(
            "ledger header of {} bytes exceeds {MAX_HEADER_LEN}",
            header_raw.len()
        )));
    }
    match parse_header(header_raw) {
        Some((hseq, _)) if hseq != seq => Err(FlatStateError::invalid(format!(
            "ledger header carries sequence {hseq}, expected {seq}"
        ))),
        Some((_, account_hash)) => Ok(Some(account_hash)),
        None => Ok(None),
    }
}

pub(crate) fn store_exists(dir: &Path) -> std::io::Result<bool> {
    if !dir.is_dir() {
        return Ok(false);
    }
    Ok(dir.join(JOURNAL_FILE).exists()
        || dir.join(CHECKPOINT_FILE).exists()
        || !list_segment_files(dir)?.is_empty())
}

impl FlatState {
    pub(crate) fn empty(mut cfg: FlatStateConfig, journal: Journal, lock: File) -> Self {
        cfg.retention = cfg.retention.max(1);
        let arena = Arena::new();
        let log = Log::new(&cfg.dir, cfg.segment_bytes, cfg.record_cache_capacity);
        let lookup = Arc::new(RwLock::new(NodeLookupInner {
            mode: cfg.hash_index,
            index: HashIndex::default(),
            arena: Arc::new(arena.snapshot()),
            segments: log.snapshot(),
            latest_snapshot: None,
        }));
        Self {
            cfg,
            arena,
            versions: VecDeque::new(),
            log,
            journal,
            lookup,
            since_sync: 0,
            since_checkpoint: 0,
            commit_epoch: 0,
            checkpoint_seq: None,
            checkpoint_epoch: None,
            checkpoint_bytes: 0,
            compaction_gen: 0,
            compaction_commit_in_flight: Arc::new(AtomicBool::new(false)),
            pending_undo_remap: std::collections::HashMap::new(),
            pending_ranges_stale: false,
            recovery: RecoveryReport::default(),
            _lock: lock,
        }
    }

    /// Creates a new, empty store in `cfg.dir` (the directory is created if
    /// needed). Fails with [`FlatStateError::AlreadyExists`] if a store is
    /// already there.
    pub fn create(cfg: FlatStateConfig) -> Result<Self, FlatStateError> {
        std::fs::create_dir_all(&cfg.dir)?;
        if store_exists(&cfg.dir)? {
            return Err(FlatStateError::AlreadyExists(cfg.dir));
        }
        let lock = lock_dir(&cfg.dir)?;
        // Again under the lock: another instance may have created one meanwhile.
        if store_exists(&cfg.dir)? {
            return Err(FlatStateError::AlreadyExists(cfg.dir));
        }
        let journal = Journal::create(&cfg.dir)?;
        if cfg.sync != SyncMode::Never {
            journal.sync()?;
            sync_dir(&cfg.dir)?;
        }
        Ok(Self::empty(cfg, journal, lock))
    }

    /// `true` when writes should be made durable with `fsync`.
    pub(crate) fn durable(&self) -> bool {
        self.cfg.sync != SyncMode::Never
    }

    // ---- versions -----------------------------------------------------------

    pub(crate) fn latest(&self) -> Option<&Version> {
        self.versions.back()
    }

    pub(crate) fn version(&self, seq: u32) -> Option<&Version> {
        let i = self.versions.partition_point(|v| v.seq <= seq);
        i.checked_sub(1)
            .and_then(|j| self.versions.get(j))
            .filter(|v| v.seq == seq)
    }

    pub(crate) fn current_root(&self) -> u32 {
        self.latest().map_or(NIL, |v| v.root)
    }

    pub(crate) fn hash_of_root(&self, root: u32) -> Hash {
        if root == NIL {
            ZERO_HASH
        } else {
            self.arena.inner(root).hash()
        }
    }

    /// State root of the latest committed ledger (all zero when empty).
    pub fn root_hash(&self) -> Hash {
        self.latest().map_or(ZERO_HASH, |v| v.root_hash)
    }

    /// Sequence of the latest committed ledger (`0` when the store is empty).
    pub fn latest_seq(&self) -> u32 {
        self.latest().map_or(0, |v| v.seq)
    }

    /// State root of retained ledger `seq`, or `None` if it is not retained.
    pub fn root_at(&self, seq: u32) -> Option<Hash> {
        self.version(seq).map(|v| v.root_hash)
    }

    /// `true` if ledger `seq` is inside the retention window.
    pub fn is_retained(&self, seq: u32) -> bool {
        self.version(seq).is_some()
    }

    /// Oldest and newest retained ledger sequences.
    pub fn retained_range(&self) -> Option<(u32, u32)> {
        Some((self.versions.front()?.seq, self.versions.back()?.seq))
    }

    /// Raw ledger header stored for retained ledger `seq`.
    pub fn header_at(&self, seq: u32) -> Option<&[u8]> {
        self.version(seq).map(|v| v.header.as_slice())
    }

    /// What the last [`FlatState::open`] had to do to bring the store back.
    pub fn recovery_report(&self) -> &RecoveryReport {
        &self.recovery
    }

    /// Current append position of the object log as `(segment id, byte offset)`.
    pub fn log_position(&self) -> (u32, u64) {
        self.log.position()
    }

    /// Current compaction generation (incremented on every compaction commit or reseed).
    #[must_use]
    pub const fn compaction_generation(&self) -> u64 {
        self.compaction_gen
    }

    fn snapshot_components(&self) -> (Arc<ArenaSnapshot>, Arc<SegmentTable>) {
        let guard = self.lookup.read().unwrap_or_else(|e| e.into_inner());
        (Arc::clone(&guard.arena), Arc::clone(&guard.segments))
    }

    /// Captures an immutable, lock-free [`StateSnapshot`] of the latest committed ledger.
    #[must_use]
    pub fn snapshot(&self) -> Option<Arc<StateSnapshot>> {
        let v = self.latest()?;
        let (arena, segments) = self.snapshot_components();
        Some(Arc::new(StateSnapshot {
            seq: v.seq,
            root: v.root,
            root_hash: v.root_hash,
            header: Arc::from(v.header.as_slice()),
            arena,
            segments,
        }))
    }

    /// Captures an immutable, lock-free [`StateSnapshot`] of retained ledger `seq`.
    #[must_use]
    pub fn snapshot_at(&self, seq: u32) -> Option<Arc<StateSnapshot>> {
        let v = self.version(seq)?;
        let (arena, segments) = self.snapshot_components();
        Some(Arc::new(StateSnapshot {
            seq: v.seq,
            root: v.root,
            root_hash: v.root_hash,
            header: Arc::from(v.header.as_slice()),
            arena,
            segments,
        }))
    }

    /// Captures immutable, lock-free [`StateSnapshot`]s for multiple retained ledger
    /// sequences in one pass, sharing a single [`ArenaSnapshot`] and [`SegmentTable`]
    /// across all returned snapshots.
    #[must_use]
    pub fn snapshots_at(&self, seqs: &[u32]) -> Vec<Option<Arc<StateSnapshot>>> {
        let mut shared: Option<(Arc<ArenaSnapshot>, Arc<SegmentTable>)> = None;
        seqs.iter()
            .map(|&seq| {
                let v = self.version(seq)?;
                let (arena, segments) = shared.get_or_insert_with(|| self.snapshot_components());
                Some(Arc::new(StateSnapshot {
                    seq: v.seq,
                    root: v.root,
                    root_hash: v.root_hash,
                    header: Arc::from(v.header.as_slice()),
                    arena: Arc::clone(arena),
                    segments: Arc::clone(segments),
                }))
            })
            .collect()
    }

    /// Returns a concurrent [`NodeLookupHandle`] for by-hash SHAMap node lookups
    /// that never acquires `Mutex<FlatState>`.
    #[must_use]
    pub fn node_lookup_handle(&self) -> NodeLookupHandle {
        NodeLookupHandle {
            inner: Arc::clone(&self.lookup),
        }
    }

    /// Refreshes the arena and segment snapshots visible to [`NodeLookupHandle`] readers.
    fn update_latest_snapshot(guard: &mut NodeLookupInner, versions: &VecDeque<Version>) {
        guard.latest_snapshot = versions.back().map(|v| {
            Arc::new(StateSnapshot {
                seq: v.seq,
                root: v.root,
                root_hash: v.root_hash,
                header: Arc::from(v.header.as_slice()),
                arena: Arc::clone(&guard.arena),
                segments: Arc::clone(&guard.segments),
            })
        });
    }

    pub(crate) fn refresh_lookup_snapshot(&self) {
        let mut guard = self.lookup.write().unwrap_or_else(|e| e.into_inner());
        guard.arena = Arc::new(self.arena.snapshot());
        guard.segments = self.log.snapshot();
        Self::update_latest_snapshot(&mut guard, &self.versions);
    }

    // ---- reads --------------------------------------------------------------

    fn get_in(&self, root: u32, key: &Key) -> Result<Option<Vec<u8>>, FlatStateError> {
        let Some(leaf) = self.arena.find_leaf(root, key) else {
            return Ok(None);
        };
        let rec = self.log.read(self.arena.leaf_loc(leaf))?;
        if rec.key != *key {
            return Ok(None);
        }
        if rec.is_tombstone() {
            return Err(FlatStateError::corrupt("tree leaf points at a tombstone"));
        }
        Ok(Some(rec.into_blob()))
    }

    /// Reads the object stored under `key` in the latest ledger.
    ///
    /// One tree walk in RAM, then one positioned read of the log.
    pub fn get(&self, key: &Key) -> Result<Option<Vec<u8>>, FlatStateError> {
        self.get_in(self.current_root(), key)
    }

    /// Reads `key` as of retained ledger `seq`. Returns `Ok(None)` both when the
    /// key is absent and when `seq` is not retained (see [`FlatState::is_retained`]).
    pub fn get_at(&self, seq: u32, key: &Key) -> Result<Option<Vec<u8>>, FlatStateError> {
        match self.version(seq) {
            Some(v) => self.get_in(v.root, key),
            None => Ok(None),
        }
    }

    pub(crate) fn leaf_key(&self, leaf: u32) -> Result<Key, FlatStateError> {
        Ok(self.log.read(self.arena.leaf_loc(leaf))?.key)
    }

    fn succ_in(
        &self,
        root: u32,
        key: &Key,
        limit: Option<&Key>,
    ) -> Result<Option<Key>, FlatStateError> {
        self.arena
            .succ(root, key, limit, |leaf| self.leaf_key(leaf))
    }

    /// `ReadView::succ`: the smallest key strictly greater than `key` and, when
    /// `limit` is given, strictly less than `limit`, in the latest ledger.
    ///
    /// # Panics
    ///
    /// Panics if the object log cannot be read (leaf keys live on disk). Use
    /// [`FlatState::try_succ`] to handle that as an error.
    pub fn succ(&self, key: &Key, limit: Option<&Key>) -> Option<Key> {
        self.try_succ(key, limit)
            .expect("xrpl-bonneville: object log read failed during succ()")
    }

    /// Fallible form of [`FlatState::succ`].
    pub fn try_succ(&self, key: &Key, limit: Option<&Key>) -> Result<Option<Key>, FlatStateError> {
        self.succ_in(self.current_root(), key, limit)
    }

    /// [`FlatState::try_succ`] as of retained ledger `seq` (`Ok(None)` if not retained).
    pub fn succ_at(
        &self,
        seq: u32,
        key: &Key,
        limit: Option<&Key>,
    ) -> Result<Option<Key>, FlatStateError> {
        match self.version(seq) {
            Some(v) => self.succ_in(v.root, key, limit),
            None => Ok(None),
        }
    }

    fn leaf_wire(&self, leaf: u32) -> Result<Vec<u8>, FlatStateError> {
        let rec = self.log.read(self.arena.leaf_loc(leaf))?;
        if rec.is_tombstone() {
            return Err(FlatStateError::corrupt("tree leaf points at a tombstone"));
        }
        let key = rec.key;
        let mut out = rec.into_blob();
        out.reserve_exact(33);
        out.extend_from_slice(&key);
        out.push(xrpl_shamap::WIRE_TYPE_ACCOUNT_STATE);
        Ok(out)
    }

    /// Serves the tree node at `id` of retained ledger `seq` in `rippled` wire
    /// format (what `TMLedgerData` carries in `TMLedgerNode.nodedata`): inner
    /// nodes compressed or full, leaves as `blob || key || 0x01`.
    ///
    /// `Ok(None)` when the ledger is not retained, when `id` is malformed, or
    /// when no node has exactly that id (same as `rippled`'s `getNodeFat`).
    pub fn node_by_id(&self, seq: u32, id: &NodeId) -> Result<Option<Vec<u8>>, FlatStateError> {
        let Some(v) = self.version(seq) else {
            return Ok(None);
        };
        if !id.is_valid() {
            return Ok(None);
        }
        match self.arena.node_at(v.root, usize::from(id.depth), &id.path) {
            Slot::Empty => Ok(None),
            Slot::Inner(n) => Ok(Some(self.arena.inner_wire(n))),
            Slot::Leaf(l) => {
                let wire = self.leaf_wire(l)?;
                // The walk only checked `depth` nibbles; they are the leaf's own prefix.
                debug_assert!({
                    let key: Key = wire[wire.len() - 33..wire.len() - 1]
                        .try_into()
                        .expect("key");
                    mask_key(usize::from(id.depth), &key) == id.path
                });
                Ok(Some(wire))
            }
        }
    }

    /// Returns the 32-byte Merkle hash of the node at `(depth, path)` in retained
    /// ledger `seq` purely from the in-RAM arena (zero disk I/O), or `None` if `seq`
    /// is not retained or the slot is empty.
    pub fn slot_hash_at(&self, seq: u32, depth: u8, path: &[u8; 32]) -> Option<Hash> {
        let v = self.version(seq)?;
        if usize::from(depth) > 64 {
            return None;
        }
        match self.arena.node_at(v.root, usize::from(depth), path) {
            Slot::Empty => None,
            Slot::Inner(n) => Some(self.arena.inner(n).hash()),
            Slot::Leaf(l) => Some(self.arena.leaf_hash(l)),
        }
    }

    /// Serves a tree node by its hash, in the same wire format as
    /// [`FlatState::node_by_id`]. Which nodes can be found depends on
    /// [`HashIndexMode`]; unknown hashes return `Ok(None)`.
    pub fn node_by_hash(&self, hash: &Hash) -> Result<Option<Vec<u8>>, FlatStateError> {
        self.node_lookup_handle().node_by_hash(hash)
    }

    /// Serves a tree node by its hash in `NodeStore`-prefixed format
    /// (`MIN\0` + 512 bytes for inner nodes, `MLN\0` + `blob || key` for state leaves).
    /// Which nodes can be found depends on [`HashIndexMode`]; unknown hashes return `Ok(None)`.
    pub fn node_by_hash_prefixed(&self, hash: &Hash) -> Result<Option<Vec<u8>>, FlatStateError> {
        self.node_lookup_handle().node_by_hash_prefixed(hash)
    }

    /// Visits every state leaf `(key, blob)` in retained ledger `seq` in ascending
    /// key order. Returns `Ok(true)` if `seq` is retained, or `Ok(false)` if not.
    pub fn visit_leaves_at<F>(&self, seq: u32, mut f: F) -> Result<bool, FlatStateError>
    where
        F: FnMut(Key, Vec<u8>) -> Result<(), FlatStateError>,
    {
        let Some(v) = self.version(seq) else {
            return Ok(false);
        };
        if v.root == NIL {
            return Ok(true);
        }
        let mut stack: Vec<(u32, usize)> = Vec::with_capacity(64);
        stack.push((v.root, 0));
        while let Some((node, branch)) = stack.last_mut() {
            if *branch >= 16 {
                stack.pop();
                continue;
            }
            let b = *branch;
            *branch += 1;
            match self.arena.inner(*node).branch(b) {
                Slot::Empty => {}
                Slot::Inner(child) => stack.push((child, 0)),
                Slot::Leaf(l) => {
                    let rec = self.log.read(self.arena.leaf_loc(l))?;
                    if rec.is_tombstone() {
                        return Err(FlatStateError::corrupt("tree leaf points at a tombstone"));
                    }
                    f(rec.key, rec.into_blob())?;
                }
            }
        }
        Ok(true)
    }

    /// Computes the exact state root hash that would result from applying `changes`
    /// on top of retained ledger `parent_seq`, without writing to disk or mutating
    /// any retained version. Returns `Ok(None)` if `parent_seq` is not retained.
    pub fn preview_root_at(
        &mut self,
        parent_seq: u32,
        changes: &[(Key, Option<Vec<u8>>)],
    ) -> Result<Option<Hash>, FlatStateError> {
        let Some(parent_root) = self.version(parent_seq).map(|v| v.root) else {
            return Ok(None);
        };
        if changes.is_empty() {
            return Ok(Some(self.hash_of_root(parent_root)));
        }

        let mut order: Vec<usize> = (0..changes.len()).collect();
        order.sort_unstable_by(|a, b| changes[*a].0.cmp(&changes[*b].0));
        for w in order.windows(2) {
            if changes[w[0]].0 == changes[w[1]].0 {
                return Err(FlatStateError::invalid("duplicate key in ledger changes"));
            }
        }
        for (_, value) in changes {
            if let Some(blob) = value {
                if blob.is_empty() || blob.len() > MAX_BLOB_LEN {
                    return Err(FlatStateError::invalid(format!(
                        "object blob of {} bytes is not storable",
                        blob.len()
                    )));
                }
            }
        }

        let resolved = self.resolve_and_hash_changes(parent_root, changes, &order)?;

        // Dummy non-zero location for temporary preview leaves (freed immediately below).
        let dummy_loc = Loc::new(1, SEG_HEADER_LEN, padded_len(0));
        let mut ops: Vec<LeafOp> = Vec::with_capacity(order.len());
        for (&i, (hit, hash)) in order.iter().zip(&resolved) {
            let (key, value) = &changes[i];
            let prev = match hit {
                Some((_, k, loc)) if k == key => Some(*loc),
                _ => None,
            };
            let op_hit = hit.map(|(l, k, _)| (l, k));
            match value {
                Some(_) => {
                    let h =
                        hash.ok_or_else(|| FlatStateError::corrupt("missing leaf hash for put"))?;
                    ops.push(LeafOp {
                        key: *key,
                        new: Some((h, dummy_loc)),
                        hit: op_hit,
                    });
                }
                None => {
                    if prev.is_none() {
                        continue;
                    }
                    ops.push(LeafOp {
                        key: *key,
                        new: None,
                        hit: op_hit,
                    });
                }
            }
        }
        if ops.is_empty() {
            return Ok(Some(self.hash_of_root(parent_root)));
        }

        let out = self.arena.apply(parent_root, &ops);
        let root_hash = self.hash_of_root(out.root);
        self.rollback_apply(&out, None);
        Ok(Some(root_hash))
    }

    /// Computes the exact set of state changes `(key, Some(blob) | None)` needed to
    /// transform this store's current tip into `target`, pruning all identical subtrees
    /// in `O(1)` by comparing 32-byte Merkle hashes.
    ///
    /// This lets Bonneville fast-forward across any fork or multi-ledger catch-up gap
    /// in milliseconds without needing the parent `SHAMap` in RAM or running `bulk_load`.
    #[allow(clippy::type_complexity)]
    pub fn diff_to_shamap(
        &self,
        target: &xrpl_shamap::SHAMap,
    ) -> Result<Vec<(Key, Option<Vec<u8>>)>, FlatStateError> {
        use std::collections::BTreeMap;
        use xrpl_shamap::SHAMapSlotView;

        let flat_root = self.current_root();
        let flat_hash = self.hash_of_root(flat_root);
        let target_hash = target.root_hash();
        if flat_hash == target_hash {
            return Ok(Vec::new());
        }

        let mut changes: BTreeMap<Key, Option<Vec<u8>>> = BTreeMap::new();

        fn set_nibble(path: &mut [u8; 32], depth: usize, branch: usize) {
            let byte = &mut path[depth / 2];
            if depth.is_multiple_of(2) {
                *byte = (*byte & 0x0F) | ((branch as u8) << 4);
            } else {
                *byte = (*byte & 0xF0) | (branch as u8);
            }
        }

        fn collect_flat_deletes(
            st: &FlatState,
            slot: Slot,
            out: &mut BTreeMap<Key, Option<Vec<u8>>>,
        ) -> Result<(), FlatStateError> {
            match slot {
                Slot::Empty => Ok(()),
                Slot::Leaf(l) => {
                    let key = st.leaf_key(l)?;
                    out.entry(key).or_insert(None);
                    Ok(())
                }
                Slot::Inner(n) => {
                    let mut stack = vec![n];
                    while let Some(cur) = stack.pop() {
                        for child in st.arena.inner(cur).expand() {
                            match child {
                                Slot::Empty => {}
                                Slot::Leaf(l) => {
                                    let key = st.leaf_key(l)?;
                                    out.entry(key).or_insert(None);
                                }
                                Slot::Inner(c) => stack.push(c),
                            }
                        }
                    }
                    Ok(())
                }
            }
        }

        fn walk(
            st: &FlatState,
            target: &xrpl_shamap::SHAMap,
            depth: u8,
            path: [u8; 32],
            flat_slot: Slot,
            out: &mut BTreeMap<Key, Option<Vec<u8>>>,
        ) -> Result<(), FlatStateError> {
            let t_slot = target
                .slot_at(depth, &path)
                .map_err(|e| FlatStateError::invalid(e.to_string()))?;
            match (flat_slot, t_slot) {
                (Slot::Empty, SHAMapSlotView::Empty) => Ok(()),
                (Slot::Inner(n), SHAMapSlotView::Unloaded { hash })
                    if st.arena.inner(n).hash() == hash =>
                {
                    Ok(())
                }
                (Slot::Leaf(l), SHAMapSlotView::Unloaded { hash })
                    if st.arena.leaf_hash(l) == hash =>
                {
                    Ok(())
                }
                (_, SHAMapSlotView::Unloaded { .. }) => Err(FlatStateError::invalid(
                    "pruned SHAMap subtree hash does not match Bonneville tip",
                )),
                (Slot::Empty, _) => target
                    .visit_subtree_leaves(depth, &path, &mut |k, data| {
                        out.insert(k, Some(data.to_vec()));
                    })
                    .map_err(|e| FlatStateError::invalid(e.to_string())),
                (slot, SHAMapSlotView::Empty) => collect_flat_deletes(st, slot, out),
                (Slot::Leaf(l), SHAMapSlotView::Leaf { key, hash, data }) => {
                    if st.arena.leaf_hash(l) == hash {
                        return Ok(());
                    }
                    let old_key = st.leaf_key(l)?;
                    if old_key != key {
                        out.entry(old_key).or_insert(None);
                    }
                    out.insert(key, Some(data.to_vec()));
                    Ok(())
                }
                (Slot::Inner(n), SHAMapSlotView::Inner { hash }) => {
                    if st.arena.inner(n).hash() == hash {
                        return Ok(());
                    }
                    let children = st.arena.inner(n).expand();
                    for (b, child) in children.into_iter().enumerate() {
                        let mut child_path = path;
                        set_nibble(&mut child_path, usize::from(depth), b);
                        walk(st, target, depth + 1, child_path, child, out)?;
                    }
                    Ok(())
                }
                (Slot::Inner(n), SHAMapSlotView::Leaf { key, data, .. }) => {
                    collect_flat_deletes(st, Slot::Inner(n), out)?;
                    out.insert(key, Some(data.to_vec()));
                    Ok(())
                }
                (Slot::Leaf(l), SHAMapSlotView::Inner { .. }) => {
                    let old_key = st.leaf_key(l)?;
                    out.entry(old_key).or_insert(None);
                    target
                        .visit_subtree_leaves(depth, &path, &mut |k, data| {
                            out.insert(k, Some(data.to_vec()));
                        })
                        .map_err(|e| FlatStateError::invalid(e.to_string()))
                }
            }
        }

        let root_slot = if flat_root == NIL {
            Slot::Empty
        } else {
            Slot::Inner(flat_root)
        };
        walk(self, target, 0, [0u8; 32], root_slot, &mut changes)?;
        Ok(changes.into_iter().collect())
    }

    // ---- stats / sync -------------------------------------------------------

    /// Current size and memory figures.
    pub fn stats(&self) -> FlatStats {
        let lists: usize = self
            .versions
            .iter()
            .map(|v| {
                (v.garbage_inner.capacity()
                    + v.garbage_leaf.capacity()
                    + v.created_inner.capacity()
                    + v.created_leaf.capacity())
                    * 4
                    + v.header.capacity()
                    + std::mem::size_of::<Version>()
            })
            .sum();
        let index_ram = self
            .lookup
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .index
            .ram_bytes();
        FlatStats {
            objects: self.latest().map_or(0, |v| v.objects),
            inner_nodes: self.latest().map_or(0, |v| v.inner_nodes),
            tree_ram_bytes: self.arena.capacity_bytes(),
            index_ram_bytes: index_ram + lists as u64,
            disk_bytes: self.log.total_bytes() + self.journal.len + self.checkpoint_bytes,
            live_bytes: self.log.live_bytes(),
            retained_ledgers: self.versions.len() as u32,
        }
    }

    /// Finer-grained counters than [`FlatState::stats`].
    pub fn detail(&self) -> crate::FlatDetail {
        let hash_index_entries = self
            .lookup
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .index
            .len() as u64;
        crate::FlatDetail {
            arena_leaf_entries: self.arena.leaves.live(),
            arena_inner_nodes: self.arena.live_inner(),
            hash_index_entries,
            segments: self.log.iter().count() as u32,
            log_bytes: self.log.total_bytes(),
            tombstone_bytes: self.log.tomb_bytes(),
            journal_bytes: self.journal.len,
            checkpoint_bytes: self.checkpoint_bytes,
            checkpoint_seq: self.checkpoint_seq,
        }
    }

    /// Hot-record cache statistics as `(hits, misses, len, capacity)`.
    #[must_use]
    pub fn cache_stats(&self) -> (u64, u64, usize, usize) {
        self.log.cache_stats()
    }

    /// Number of live state objects (leaves) in the latest committed ledger.
    #[must_use]
    pub fn live_leaf_count(&self) -> usize {
        self.latest().map_or(0, |v| v.objects as usize)
    }

    /// Flushes everything written so far to stable storage (`fdatasync` on every
    /// dirty segment, then on the journal).
    pub fn sync(&self) -> Result<(), FlatStateError> {
        self.log.sync_dirty()?;
        self.journal.sync()?;
        Ok(())
    }

    // ---- version bookkeeping ------------------------------------------------

    /// Adds `bytes` of dead data to the segment holding `loc`.
    fn account_dead_in_log(log: &mut Log, loc: Loc) {
        let size = match loc.len_hint() {
            Some(n) => n,
            None => log.read(loc).map(|r| r.padded_len()).unwrap_or(0),
        };
        if let Some(seg) = log.seg_mut(loc.seg()) {
            seg.live_bytes = seg.live_bytes.saturating_sub(size as u64);
        }
    }

    /// Makes `version` the latest one and expires versions beyond the retention window.
    pub(crate) fn publish(
        &mut self,
        mut version: Version,
        created_inner: Vec<u32>,
        created_leaf: Vec<u32>,
    ) {
        let Self {
            cfg,
            arena,
            versions,
            log,
            lookup,
            commit_epoch,
            ..
        } = self;
        let mut guard = lookup.write().unwrap_or_else(|e| e.into_inner());
        if cfg.hash_index != HashIndexMode::Off {
            for &n in &created_inner {
                guard.index.insert_inner(arena, n);
            }
            for &l in &created_leaf {
                guard.index.insert_leaf(arena, l);
            }
            if cfg.hash_index == HashIndexMode::Recent {
                version.created_inner = created_inner;
                version.created_leaf = created_leaf;
            }
        }
        versions.push_back(version);
        *commit_epoch = commit_epoch.wrapping_add(1);
        if versions.len() > cfg.retention as usize {
            // Release the old snapshot's Arc refs before freeing retired nodes so chunks
            // not pinned by an external StateSnapshot mutate in place without CoW copies.
            guard.latest_snapshot = None;
            guard.arena = Arc::new(Arena::new().snapshot());
            while versions.len() > cfg.retention as usize {
                Self::drop_oldest_inner(cfg.hash_index, versions, arena, log, &mut guard.index);
            }
        }
        guard.arena = Arc::new(arena.snapshot());
        guard.segments = log.snapshot();
        Self::update_latest_snapshot(&mut guard, versions);
    }

    /// Publishes an incremental tree update produced by [`Arena::apply`].
    pub(crate) fn publish_update(
        &mut self,
        seq: u32,
        out: UpdateOut,
        root_hash: Hash,
        objects: u64,
        inner_nodes: u64,
        header: Vec<u8>,
    ) {
        self.publish(
            Version {
                seq,
                root: out.root,
                root_hash,
                objects,
                inner_nodes,
                header,
                garbage_inner: out.garbage_inner,
                garbage_leaf: out.garbage_leaf,
                created_inner: Vec::new(),
                created_leaf: Vec::new(),
            },
            out.created_inner,
            out.created_leaf,
        );
    }

    /// Publishes a full base ledger produced by [`BulkBuilder::finish`].
    pub(crate) fn publish_base(
        &mut self,
        seq: u32,
        built: Built,
        root_hash: Hash,
        header: Vec<u8>,
    ) {
        let mut version = Version {
            seq,
            root: built.root,
            root_hash,
            objects: built.leaves,
            inner_nodes: built.inner,
            header,
            garbage_inner: Vec::new(),
            garbage_leaf: Vec::new(),
            created_inner: Vec::new(),
            created_leaf: Vec::new(),
        };
        let Self {
            cfg,
            arena,
            versions,
            log,
            lookup,
            commit_epoch,
            ..
        } = self;
        let mut guard = lookup.write().unwrap_or_else(|e| e.into_inner());
        match cfg.hash_index {
            HashIndexMode::Full => {
                Self::index_everything_into(arena, &mut guard.index);
            }
            // The base ledger's nodes are not "recent"; only its root is reachable by hash.
            HashIndexMode::Recent if built.root != NIL => {
                guard.index.insert_inner(arena, built.root);
                version.created_inner = vec![built.root];
            }
            _ => {}
        }
        versions.push_back(version);
        *commit_epoch = commit_epoch.wrapping_add(1);
        if versions.len() > cfg.retention as usize {
            // Release the old snapshot's Arc refs before freeing retired nodes so chunks
            // not pinned by an external StateSnapshot mutate in place without CoW copies.
            guard.latest_snapshot = None;
            guard.arena = Arc::new(Arena::new().snapshot());
            while versions.len() > cfg.retention as usize {
                Self::drop_oldest_inner(cfg.hash_index, versions, arena, log, &mut guard.index);
            }
        }
        guard.arena = Arc::new(arena.snapshot());
        guard.segments = log.snapshot();
        Self::update_latest_snapshot(&mut guard, versions);
    }

    fn rollback_apply(&mut self, out: &UpdateOut, rolled_seg: Option<(u32, u32)>) {
        self.arena.rollback(out);
        if let Some((seg, prev_active)) = rolled_seg {
            if self.log.seg(seg).is_some_and(|s| s.len == SEG_HEADER_LEN) {
                let _ = self.log.remove_segment(seg);
                self.log.active = prev_active;
            }
        }
    }

    fn drop_oldest_inner(
        hash_index_mode: HashIndexMode,
        versions: &mut VecDeque<Version>,
        arena: &mut Arena,
        log: &mut Log,
        index: &mut HashIndex,
    ) {
        let Some(old) = versions.pop_front() else {
            return;
        };
        if hash_index_mode == HashIndexMode::Recent {
            let shared_root = match versions.front() {
                Some(next) if next.root == old.root => old.root,
                _ => NIL,
            };
            for &n in &old.created_inner {
                if n == shared_root {
                    // A ledger without state changes shares its root with the next
                    // one: hand the index entry over instead of dropping it.
                    if let Some(next) = versions.front_mut() {
                        next.created_inner.push(n);
                    }
                    continue;
                }
                index.remove_inner(arena, n);
            }
            for &l in &old.created_leaf {
                index.remove_leaf(arena, l);
            }
        }
        let full = hash_index_mode == HashIndexMode::Full;
        let (garbage_inner, garbage_leaf) = match versions.front_mut() {
            Some(next) => (
                std::mem::take(&mut next.garbage_inner),
                std::mem::take(&mut next.garbage_leaf),
            ),
            None => (Vec::new(), Vec::new()),
        };
        for n in garbage_inner {
            if full {
                index.remove_inner(arena, n);
            }
            arena.free_inner(n);
        }
        for l in garbage_leaf {
            let loc = arena.leaf_loc(l);
            Self::account_dead_in_log(log, loc);
            if full {
                index.remove_leaf(arena, l);
            }
            arena.free_leaf(l);
        }
    }

    /// Drops the oldest retained version and frees every node only it referenced.
    #[allow(dead_code)]
    pub(crate) fn drop_oldest(&mut self) {
        let Self {
            cfg,
            arena,
            versions,
            log,
            lookup,
            ..
        } = self;
        let mut guard = lookup.write().unwrap_or_else(|e| e.into_inner());
        guard.latest_snapshot = None;
        guard.arena = Arc::new(Arena::new().snapshot());
        Self::drop_oldest_inner(cfg.hash_index, versions, arena, log, &mut guard.index);
        guard.arena = Arc::new(arena.snapshot());
        guard.segments = log.snapshot();
        Self::update_latest_snapshot(&mut guard, versions);
    }

    /// Resolves, for each key, the leaf its walk ends on in the tree at `root`
    /// together with that leaf's real key and location (served from the sharded
    /// hot-record cache on hit, or `pread` + CRC32C on miss).
    pub(crate) fn resolve_hits(
        &self,
        root: u32,
        keys: &[Key],
    ) -> Result<Vec<Option<Hit>>, FlatStateError> {
        let one = |key: &Key| -> Result<Option<Hit>, FlatStateError> {
            match self.arena.find_leaf(root, key) {
                None => Ok(None),
                Some(l) => {
                    let loc = self.arena.leaf_loc(l);
                    Ok(Some((l, self.log.read_key(loc)?, loc)))
                }
            }
        };
        if keys.len() >= PAR_MIN_OPS {
            keys.par_iter()
                .with_min_len(PAR_OPS_MIN_LEN)
                .map(one)
                .collect()
        } else {
            keys.iter().map(one).collect()
        }
    }

    /// Fused single-pass hit resolution (via `RecordCache` / disk) and leaf
    /// SHA-512Half hashing for `changes` in `order`.
    #[allow(clippy::type_complexity)]
    fn resolve_and_hash_changes(
        &self,
        root: u32,
        changes: &[(Key, Option<Vec<u8>>)],
        order: &[usize],
    ) -> Result<Vec<(Option<Hit>, Option<Hash>)>, FlatStateError> {
        let one = |&i: &usize| -> Result<(Option<Hit>, Option<Hash>), FlatStateError> {
            let (key, value) = &changes[i];
            let hit = match self.arena.find_leaf(root, key) {
                None => None,
                Some(l) => {
                    let loc = self.arena.leaf_loc(l);
                    Some((l, self.log.read_key(loc)?, loc))
                }
            };
            let hash = value
                .as_ref()
                .map(|blob| compute_leaf_hash(SHAMapKind::State, key, blob));
            Ok((hit, hash))
        };
        if order.len() >= PAR_MIN_OPS {
            order
                .par_iter()
                .with_min_len(PAR_OPS_MIN_LEN)
                .map(one)
                .collect()
        } else {
            order.iter().map(one).collect()
        }
    }

    // ---- apply_ledger -------------------------------------------------------

    /// Commits validated ledger `seq`: `changes` holds every state object the
    /// ledger created or modified (`Some(new blob)`) or deleted (`None`).
    /// Returns the new state root.
    ///
    /// `seq` must be greater than the latest committed sequence. When
    /// `header_raw` is a raw `rippled` ledger header (118 or 150 bytes) its
    /// `account_hash` must equal the computed root, otherwise nothing is
    /// committed and [`FlatStateError::RootMismatch`] is returned. Deleting a key
    /// that does not exist is a no-op.
    ///
    /// Commit order: object records, journal entry, `fsync` (per
    /// [`SyncMode`]), then the new root becomes visible.
    pub fn apply_ledger(
        &mut self,
        seq: u32,
        header_raw: &[u8],
        changes: &[(Key, Option<Vec<u8>>)],
    ) -> Result<Hash, FlatStateError> {
        let expected_root = check_header(seq, header_raw)?;
        self.apply_ledger_core(seq, changes, false, Some(expected_root), |_| {
            Ok(header_raw.to_vec())
        })
    }

    /// Computes the new state root from `changes` on top of the latest committed ledger,
    /// invokes `build_header(root_hash)` to obtain the encoded ledger header bytes, and
    /// commits the already-computed tree update in a single pass without hashing or
    /// applying twice.
    pub fn apply_ledger_with_header<F>(
        &mut self,
        seq: u32,
        changes: &[(Key, Option<Vec<u8>>)],
        build_header: F,
    ) -> Result<Hash, FlatStateError>
    where
        F: FnOnce(Hash) -> Vec<u8>,
    {
        self.apply_ledger_core(seq, changes, false, None, |root_hash| {
            let header_raw = build_header(root_hash);
            if let Some(expected) = check_header(seq, &header_raw)? {
                if expected != root_hash {
                    return Err(FlatStateError::RootMismatch {
                        seq,
                        expected,
                        actual: root_hash,
                    });
                }
            }
            Ok(header_raw)
        })
    }

    /// Rewinds Bonneville back to a retained ancestor `(target_seq, expected_root)`,
    /// discarding any speculative ledgers committed above `target_seq` on a dead fork.
    ///
    /// Preserves strict sequence monotonicity in `objects-*.log`, `journal.log`, and
    /// `self.versions`, keeps outstanding [`StateSnapshot`] handles completely immutable
    /// via copy-on-write segment replacement and cache isolation, sweeps unreachable arena
    /// nodes across all [`HashIndexMode`]s and recovery paths, and invalidates any
    /// outstanding background compaction jobs.
    /// Returns the number of rolled-back ledgers (`0` if already at `(target_seq, expected_root)`).
    pub fn rollback_to_seq(
        &mut self,
        target_seq: u32,
        expected_root: Hash,
    ) -> Result<u32, FlatStateError> {
        if self.compaction_commit_in_flight.load(Ordering::Acquire)
            || !self.pending_undo_remap.is_empty()
            || self.pending_ranges_stale
        {
            return Err(FlatStateError::invalid(
                "cannot rollback while compaction or pending relocation state is active",
            ));
        }
        if self.latest_seq() == target_seq && self.root_hash() == expected_root {
            return Ok(0);
        }
        if target_seq >= self.latest_seq() {
            return Err(FlatStateError::invalid(format!(
                "rollback target seq {target_seq} is not below latest seq {}",
                self.latest_seq()
            )));
        }

        let target_idx = self
            .versions
            .iter()
            .rposition(|v| v.seq == target_seq && v.root_hash == expected_root)
            .ok_or_else(|| {
                FlatStateError::invalid(format!(
                    "rollback target seq {target_seq} root {:02X?} not retained in Bonneville",
                    &expected_root[..4]
                ))
            })?;

        let entries = self.journal.read_all()?;
        let journal_idx = entries
            .iter()
            .rposition(|e| e.seq == target_seq && e.root == expected_root)
            .ok_or_else(|| {
                FlatStateError::invalid(format!(
                    "rollback target seq {target_seq} root {:02X?} not found in journal",
                    &expected_root[..4]
                ))
            })?;
        // Refuse rollback if compaction already dropped log ranges after `target_seq`,
        // or if we would have to delete a checkpoint above `target_seq` when earlier
        // journal ranges were already dropped.
        let drops_after = entries[journal_idx + 1..]
            .iter()
            .any(|e| e.flags & crate::journal::FLAG_RANGE_DROPPED != 0);
        let drops_at_or_before = entries[..=journal_idx]
            .iter()
            .any(|e| e.flags & crate::journal::FLAG_RANGE_DROPPED != 0);
        let ckpt_above_target = self.checkpoint_seq.is_some_and(|c| c > target_seq);
        if drops_after || (ckpt_above_target && drops_at_or_before) {
            return Err(FlatStateError::invalid(format!(
                "cannot rollback to seq {target_seq}: log ranges were compacted"
            )));
        }

        // Determine the exact physical cut boundary and exact set of whole segments written
        // exclusively after `target_seq` (never treating earlier compacted output segments
        // with higher IDs as rolled-back).
        let cut: Option<(u32, u64)> = entries[journal_idx + 1..]
            .iter()
            .find(|e| e.start != e.end)
            .map(|e| e.start);
        let mut rolled_back_segs: std::collections::HashSet<u32> = std::collections::HashSet::new();
        if let Some((cut_seg, cut_off)) = cut {
            let Some(seg) = self.log.seg(cut_seg) else {
                return Err(FlatStateError::invalid(format!(
                    "rollback boundary segment {cut_seg} does not exist"
                )));
            };
            if cut_seg == 0 || cut_off < crate::log::SEG_HEADER_LEN || cut_off > seg.len {
                return Err(FlatStateError::invalid(format!(
                    "invalid rollback boundary ({cut_seg}, {cut_off}) for segment len {}",
                    seg.len
                )));
            }
            for e in &entries[..=journal_idx] {
                if e.end.0 != 0 && e.end > (cut_seg, cut_off) {
                    return Err(FlatStateError::invalid(format!(
                        "retained journal entry seq {} extends past rollback boundary ({cut_seg}, {cut_off})",
                        e.seq
                    )));
                }
            }
            for e in &entries[journal_idx + 1..] {
                if e.start != e.end {
                    if e.start < (cut_seg, cut_off) || e.end < e.start {
                        return Err(FlatStateError::invalid(format!(
                            "rolled-back journal entry seq {} has non-monotonic log range",
                            e.seq
                        )));
                    }
                    if e.start.0 != cut_seg || cut_off == crate::log::SEG_HEADER_LEN {
                        rolled_back_segs.insert(e.start.0);
                    }
                    if e.end.0 != cut_seg || cut_off == crate::log::SEG_HEADER_LEN {
                        rolled_back_segs.insert(e.end.0);
                    }
                }
            }
        }

        // Walk all surviving versions `..=target_idx` BEFORE mutating anything on disk:
        // 1. Identify every reachable inner/leaf node (works across Off/Recent/Full & recovery).
        // 2. Verify no surviving leaf points at or past `(cut_seg, cut_off)`.
        // 3. Compute exact per-segment `live_bytes` for surviving leaves.
        let mut reachable_inner: std::collections::HashSet<u32> = std::collections::HashSet::new();
        let mut reachable_leaves: std::collections::HashSet<u32> = std::collections::HashSet::new();
        let mut stack: Vec<u32> = Vec::new();
        for v in self.versions.iter().take(target_idx + 1) {
            if v.root != NIL && reachable_inner.insert(v.root) {
                stack.push(v.root);
            }
        }
        while let Some(n) = stack.pop() {
            let view = self.arena.inner(n);
            let mask = view.mask();
            let leaf_mask = view.leaf_mask();
            let mut idx = 0usize;
            for b in 0..16u32 {
                let bit = 1u16 << b;
                if mask & bit != 0 {
                    let child = view.child(idx);
                    idx += 1;
                    if leaf_mask & bit != 0 {
                        reachable_leaves.insert(child);
                    } else if reachable_inner.insert(child) {
                        stack.push(child);
                    }
                }
            }
        }
        let mut live_by_seg: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
        for &l in &reachable_leaves {
            let loc = self.arena.leaf_loc(l);
            if let Some((cut_seg, cut_off)) = cut {
                if rolled_back_segs.contains(&loc.seg())
                    || (loc.seg() == cut_seg && loc.off() >= cut_off)
                {
                    return Err(FlatStateError::corrupt(format!(
                        "surviving leaf loc ({}, {}) falls inside rollback cut ({cut_seg}, {cut_off})",
                        loc.seg(),
                        loc.off()
                    )));
                }
                if loc.seg() > cut_seg {
                    // Compaction can relocate surviving leaves into a newer segment whose ID
                    // is above `cut_seg` (while the active segment remains `cut_seg`).
                    // Verify that segment actually exists and bounds the leaf offset.
                    let Some(seg) = self.log.seg(loc.seg()) else {
                        return Err(FlatStateError::corrupt(format!(
                            "surviving leaf loc ({}, {}) references missing segment",
                            loc.seg(),
                            loc.off()
                        )));
                    };
                    if loc.off() >= seg.len {
                        return Err(FlatStateError::corrupt(format!(
                            "surviving leaf loc ({}, {}) exceeds segment len {}",
                            loc.seg(),
                            loc.off(),
                            seg.len
                        )));
                    }
                }
            }
            let size = match loc.len_hint() {
                Some(n) => n as u64,
                None => self.log.read(loc)?.padded_len() as u64,
            };
            *live_by_seg.entry(loc.seg()).or_default() += size;
        }

        // 1. Flush any dirty retained segments (required for `SyncMode::EveryN` to preserve
        //    log-before-journal durability ordering) and stage copy-on-write replacement for
        //    `cut_seg` BEFORE touching checkpoint or journal.
        let durable = self.durable();
        if durable {
            self.log.sync_dirty()?;
        }
        let staged = match cut {
            Some((cut_seg, cut_off)) if cut_off > crate::log::SEG_HEADER_LEN => {
                let (tmp_path, file, tomb_bytes) = self
                    .log
                    .stage_truncated_segment(cut_seg, cut_off, durable)?;
                Some((cut_seg, cut_off, tmp_path, file, tomb_bytes))
            }
            _ => None,
        };

        // Invalidate any pre-rollback background compaction jobs before mutating on-disk state.
        self.compaction_gen = self.compaction_gen.wrapping_add(1);

        // 2. Remove any checkpoint newer than `target_seq` before rewriting the journal
        //    so a crash cannot leave a checkpoint ahead of the truncated journal.
        let mut deleted_ckpt = false;
        if ckpt_above_target {
            let ckpt_path = self.cfg.dir.join(CHECKPOINT_FILE);
            match std::fs::remove_file(&ckpt_path) {
                Ok(()) => {
                    deleted_ckpt = true;
                    self.checkpoint_seq = None;
                    self.checkpoint_epoch = None;
                    self.checkpoint_bytes = 0;
                    if durable {
                        if let Err(e) = crate::journal::sync_dir(&self.cfg.dir) {
                            if let Some((_, _, ref tmp_path, _, _)) = staged {
                                let _ = crate::util::remove_if_exists(tmp_path);
                            }
                            return Err(FlatStateError::Io(e));
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    self.checkpoint_seq = None;
                    self.checkpoint_epoch = None;
                    self.checkpoint_bytes = 0;
                }
                Err(e) => {
                    if let Some((_, _, ref tmp_path, _, _)) = staged {
                        let _ = crate::util::remove_if_exists(tmp_path);
                    }
                    return Err(FlatStateError::Io(e));
                }
            }
        }

        // 3. Durable commit point: atomically rewrite `journal.log` to end at `target_seq`.
        //    Note: `journal.rewrite()` updates `self.journal.len` immediately after `rename`
        //    succeeds, even if a subsequent `dir_sync` fails. We distinguish pre-rename errors
        //    (no journal commit occurred) from post-rename errors (journal already committed).
        let kept = entries[..=journal_idx].to_vec();
        let journal_len_before = self.journal.len;
        let mut post_commit_err: Option<FlatStateError> = None;
        if let Err(e) = self.journal.rewrite(&kept, durable) {
            if self.journal.len == journal_len_before {
                if let Some((_, _, ref tmp_path, _, _)) = staged {
                    let _ = crate::util::remove_if_exists(tmp_path);
                }
                return Err(e);
            }
            post_commit_err = Some(e);
        }

        // 4. Post-commit segment publication: install copy-on-write replacement segment,
        //    unlink segments wholly above the cut boundary, and isolate the hot-record cache
        //    so outstanding `StateSnapshot`s remain 100% immutable. Every step completes
        //    in-memory publication unconditionally so memory never diverges from the committed
        //    journal; any post-commit I/O error is recorded and returned after publication.
        let mut staged_install_failed = false;
        if let Some((cut_seg, cut_off, tmp_path, file, tomb_bytes)) = staged {
            let live_bytes = live_by_seg.get(&cut_seg).copied().unwrap_or(0);
            if let Err(e) = self.log.install_staged_segment(
                cut_seg, &tmp_path, file, cut_off, live_bytes, tomb_bytes, durable,
            ) {
                staged_install_failed = true;
                let _ = crate::util::remove_if_exists(&tmp_path);
                if post_commit_err.is_none() {
                    post_commit_err = Some(e);
                }
            }
        }
        if let Some((cut_seg, cut_off)) = cut {
            // Only unlink `cut_seg` (if truncated down to its header) and any higher-numbered
            // segments that actually contain rolled-back ledger ranges. Segments above `cut_seg`
            // created by background compaction carry surviving relocated leaves and MUST stay.
            let mut remove_ids: Vec<u32> = rolled_back_segs.iter().copied().collect();
            remove_ids.sort_unstable();
            for id in remove_ids {
                if let Err(e) = self.log.unlink_and_forget_segment(id) {
                    if post_commit_err.is_none() {
                        post_commit_err = Some(FlatStateError::Io(e));
                    }
                }
            }
            if durable {
                if let Err(e) = crate::journal::sync_dir(&self.cfg.dir) {
                    if post_commit_err.is_none() {
                        post_commit_err = Some(FlatStateError::Io(e));
                    }
                }
            }
            // Refresh exact live_bytes on surviving segments and restore `active` to `cut_seg`
            // if it survived intact (or 0 if `cut_seg` was unlinked or staged replacement failed,
            // so the next write rolls a fresh segment rather than appending onto a compacted output segment).
            for id in self.log.ids() {
                if let Some(seg) = self.log.seg_mut(id) {
                    seg.live_bytes = live_by_seg.get(&id).copied().unwrap_or(0);
                }
            }
            self.log.active = if !staged_install_failed
                && cut_off > crate::log::SEG_HEADER_LEN
                && self.log.seg(cut_seg).is_some()
            {
                cut_seg
            } else {
                0
            };
            self.log.replace_cache();
        }
        self.since_sync = 0;
        self.since_checkpoint = if deleted_ckpt {
            self.cfg.checkpoint_every.saturating_sub(1)
        } else if let Some(ckpt_seq) = self.checkpoint_seq {
            kept.iter()
                .position(|e| e.seq == ckpt_seq)
                .map_or(kept.len(), |idx| kept.len().saturating_sub(idx + 1)) as u32
        } else {
            kept.len() as u32
        };

        // 5. Pop rolled-back versions, sweep unreachable arena nodes & hash-index entries,
        //    and publish the rewound snapshot.
        let rolled_back = (self.versions.len() - 1 - target_idx) as u32;
        self.versions.truncate(target_idx + 1);
        let mut dead_inner: Vec<u32> = Vec::new();
        self.arena.for_each_inner(|n| {
            if !reachable_inner.contains(&n) {
                dead_inner.push(n);
            }
        });
        let mut dead_leaves: Vec<u32> = Vec::new();
        self.arena.for_each_leaf(|l| {
            if !reachable_leaves.contains(&l) {
                dead_leaves.push(l);
            }
        });
        {
            let mut guard = self.lookup.write().unwrap_or_else(|e| e.into_inner());
            guard.latest_snapshot = None;
            guard.arena = Arc::new(Arena::new().snapshot());
            let indexed = self.cfg.hash_index != HashIndexMode::Off;
            for n in dead_inner {
                if indexed {
                    guard.index.remove_inner(&self.arena, n);
                }
                self.arena.free_inner(n);
            }
            for l in dead_leaves {
                if indexed {
                    guard.index.remove_leaf(&self.arena, l);
                }
                self.arena.free_leaf(l);
            }
            self.commit_epoch = self.commit_epoch.wrapping_add(1);
            guard.arena = Arc::new(self.arena.snapshot());
            guard.segments = self.log.snapshot();
            Self::update_latest_snapshot(&mut guard, &self.versions);
        }

        if let Some(err) = post_commit_err {
            return Err(err);
        }
        Ok(rolled_back)
    }

    /// Replaces the latest committed ledger at `seq == latest_seq()` with an
    /// alternate state (same-sequence fork recovery). `changes` must be the diff
    /// from the current tip at `seq` to the replacement state at `seq`.
    pub fn replace_latest_ledger(
        &mut self,
        seq: u32,
        header_raw: &[u8],
        changes: &[(Key, Option<Vec<u8>>)],
    ) -> Result<Hash, FlatStateError> {
        let expected_root = check_header(seq, header_raw)?;
        self.apply_ledger_core(seq, changes, true, Some(expected_root), |_| {
            Ok(header_raw.to_vec())
        })
    }

    /// Returns `true` if `rollback_to_seq(target_seq, _)` is currently eligible
    /// (no active compaction/relocation state and `target_seq` is retained below `latest_seq`).
    #[must_use]
    pub fn can_rollback_to_seq(&self, target_seq: u32) -> bool {
        if self.compaction_commit_in_flight.load(Ordering::Acquire)
            || !self.pending_undo_remap.is_empty()
            || self.pending_ranges_stale
        {
            return false;
        }
        target_seq > 0 && target_seq < self.latest_seq() && self.version(target_seq).is_some()
    }

    /// Rolls back speculative unvalidated ledgers above retained `target_seq` and replaces
    /// `target_seq` with the state produced by applying `changes_from_current` to the current
    /// latest ledger tip.
    ///
    /// Pre-validates the merged state root via [`FlatState::preview_root_at`] against the
    /// header's `account_hash` before mutating disk or rolling back, so a mismatched delta
    /// never truncates retained state.
    pub fn rollback_and_replace_ledger(
        &mut self,
        target_seq: u32,
        header_raw: &[u8],
        changes_from_current: &[(Key, Option<Vec<u8>>)],
    ) -> Result<Hash, FlatStateError> {
        let expected_root = check_header(target_seq, header_raw)?;
        let latest_seq = self.latest_seq();
        if target_seq == latest_seq {
            return self.replace_latest_ledger(target_seq, header_raw, changes_from_current);
        }
        if target_seq == 0 || target_seq > latest_seq {
            return Err(FlatStateError::invalid(format!(
                "rollback_and_replace_ledger target seq {target_seq} is not below latest seq {latest_seq}"
            )));
        }
        let Some((target_root, target_root_hash)) =
            self.version(target_seq).map(|v| (v.root, v.root_hash))
        else {
            return Err(FlatStateError::invalid(format!(
                "rollback_and_replace_ledger target seq {target_seq} is not retained in Bonneville"
            )));
        };
        let latest_root = self.current_root();

        let mut merged: std::collections::BTreeMap<Key, Option<Vec<u8>>> =
            std::collections::BTreeMap::new();
        for (k, v) in changes_from_current {
            if merged.insert(*k, v.clone()).is_some() {
                return Err(FlatStateError::invalid("duplicate key in ledger changes"));
            }
        }

        fn collect_latest_values(
            st: &FlatState,
            slot: Slot,
            out: &mut std::collections::BTreeMap<Key, Option<Vec<u8>>>,
        ) -> Result<(), FlatStateError> {
            match slot {
                Slot::Empty => Ok(()),
                Slot::Leaf(l) => {
                    let rec = st.log.read(st.arena.leaf_loc(l))?;
                    if rec.is_tombstone() {
                        return Err(FlatStateError::corrupt("tree leaf points at a tombstone"));
                    }
                    out.entry(rec.key).or_insert_with(|| Some(rec.into_blob()));
                    Ok(())
                }
                Slot::Inner(n) => {
                    let mut stack = vec![n];
                    while let Some(cur) = stack.pop() {
                        for child in st.arena.inner(cur).expand() {
                            match child {
                                Slot::Empty => {}
                                Slot::Leaf(l) => {
                                    let rec = st.log.read(st.arena.leaf_loc(l))?;
                                    if rec.is_tombstone() {
                                        return Err(FlatStateError::corrupt(
                                            "tree leaf points at a tombstone",
                                        ));
                                    }
                                    out.entry(rec.key).or_insert_with(|| Some(rec.into_blob()));
                                }
                                Slot::Inner(c) => stack.push(c),
                            }
                        }
                    }
                    Ok(())
                }
            }
        }

        fn collect_target_deletes(
            st: &FlatState,
            slot: Slot,
            out: &mut std::collections::BTreeMap<Key, Option<Vec<u8>>>,
        ) -> Result<(), FlatStateError> {
            match slot {
                Slot::Empty => Ok(()),
                Slot::Leaf(l) => {
                    let rec = st.log.read(st.arena.leaf_loc(l))?;
                    if rec.is_tombstone() {
                        return Err(FlatStateError::corrupt("tree leaf points at a tombstone"));
                    }
                    out.entry(rec.key).or_insert(None);
                    Ok(())
                }
                Slot::Inner(n) => {
                    let mut stack = vec![n];
                    while let Some(cur) = stack.pop() {
                        for child in st.arena.inner(cur).expand() {
                            match child {
                                Slot::Empty => {}
                                Slot::Leaf(l) => {
                                    let rec = st.log.read(st.arena.leaf_loc(l))?;
                                    if rec.is_tombstone() {
                                        return Err(FlatStateError::corrupt(
                                            "tree leaf points at a tombstone",
                                        ));
                                    }
                                    out.entry(rec.key).or_insert(None);
                                }
                                Slot::Inner(c) => stack.push(c),
                            }
                        }
                    }
                    Ok(())
                }
            }
        }

        fn diff_slots(
            st: &FlatState,
            target_slot: Slot,
            latest_slot: Slot,
            out: &mut std::collections::BTreeMap<Key, Option<Vec<u8>>>,
        ) -> Result<(), FlatStateError> {
            match (target_slot, latest_slot) {
                (Slot::Empty, Slot::Empty) => Ok(()),
                (Slot::Inner(a), Slot::Inner(b))
                    if a == b || st.arena.inner(a).hash() == st.arena.inner(b).hash() =>
                {
                    Ok(())
                }
                (Slot::Leaf(a), Slot::Leaf(b))
                    if a == b || st.arena.leaf_hash(a) == st.arena.leaf_hash(b) =>
                {
                    Ok(())
                }
                (Slot::Empty, b) => collect_latest_values(st, b, out),
                (a, Slot::Empty) => collect_target_deletes(st, a, out),
                (Slot::Leaf(a), Slot::Leaf(b)) => {
                    let rec_b = st.log.read(st.arena.leaf_loc(b))?;
                    if rec_b.is_tombstone() {
                        return Err(FlatStateError::corrupt("tree leaf points at a tombstone"));
                    }
                    let key_b = rec_b.key;
                    out.entry(key_b).or_insert_with(|| Some(rec_b.into_blob()));
                    let rec_a = st.log.read(st.arena.leaf_loc(a))?;
                    if rec_a.is_tombstone() {
                        return Err(FlatStateError::corrupt("tree leaf points at a tombstone"));
                    }
                    if rec_a.key != key_b {
                        out.entry(rec_a.key).or_insert(None);
                    }
                    Ok(())
                }
                (Slot::Inner(a), Slot::Inner(b)) => {
                    let ca = st.arena.inner(a).expand();
                    let cb = st.arena.inner(b).expand();
                    for i in 0..16 {
                        diff_slots(st, ca[i], cb[i], out)?;
                    }
                    Ok(())
                }
                (Slot::Inner(a), Slot::Leaf(b)) => {
                    collect_latest_values(st, Slot::Leaf(b), out)?;
                    collect_target_deletes(st, Slot::Inner(a), out)
                }
                (Slot::Leaf(a), Slot::Inner(b)) => {
                    collect_latest_values(st, Slot::Inner(b), out)?;
                    collect_target_deletes(st, Slot::Leaf(a), out)
                }
            }
        }

        let target_slot = if target_root == NIL {
            Slot::Empty
        } else {
            Slot::Inner(target_root)
        };
        let latest_slot = if latest_root == NIL {
            Slot::Empty
        } else {
            Slot::Inner(latest_root)
        };
        diff_slots(self, target_slot, latest_slot, &mut merged)?;
        let merged_vec: Vec<(Key, Option<Vec<u8>>)> = merged.into_iter().collect();

        // Always run preview_root_at before rollback so invalid blobs or duplicate keys
        // are rejected even for unrecognized/empty headers.
        let preview = self.preview_root_at(target_seq, &merged_vec)?;
        if let Some(expected) = expected_root {
            if preview != Some(expected) {
                return Err(FlatStateError::invalid(format!(
                    "rollback_and_replace_ledger preview root mismatch for seq {target_seq}"
                )));
            }
        }

        self.rollback_to_seq(target_seq, target_root_hash)?;
        self.replace_latest_ledger(target_seq, header_raw, &merged_vec)
    }

    fn apply_ledger_core<F>(
        &mut self,
        seq: u32,
        changes: &[(Key, Option<Vec<u8>>)],
        allow_same_seq: bool,
        prechecked_expected_root: Option<Option<Hash>>,
        resolve_header: F,
    ) -> Result<Hash, FlatStateError>
    where
        F: FnOnce(Hash) -> Result<Vec<u8>, FlatStateError>,
    {
        let prev_seq = self.latest_seq();
        let bad_seq = if allow_same_seq {
            seq == 0 || (!self.versions.is_empty() && seq < prev_seq)
        } else {
            seq == 0 || (!self.versions.is_empty() && seq <= prev_seq)
        };
        if bad_seq {
            return Err(FlatStateError::invalid(format!(
                "ledger sequence {seq} is not above the latest committed sequence {prev_seq}"
            )));
        }

        // Sort by key; reject duplicates and unusable blobs.
        let mut order: Vec<usize> = (0..changes.len()).collect();
        order.sort_unstable_by(|a, b| changes[*a].0.cmp(&changes[*b].0));
        for w in order.windows(2) {
            if changes[w[0]].0 == changes[w[1]].0 {
                return Err(FlatStateError::invalid("duplicate key in ledger changes"));
            }
        }
        for (_, value) in changes {
            if let Some(blob) = value {
                if blob.is_empty() || blob.len() > MAX_BLOB_LEN {
                    return Err(FlatStateError::invalid(format!(
                        "object blob of {} bytes is not storable",
                        blob.len()
                    )));
                }
            }
        }

        // Locate what each key currently maps to and hash the new blobs in one pass.
        let root = self.current_root();
        let resolved = self.resolve_and_hash_changes(root, changes, &order)?;

        // Lay the records out as one contiguous batch.
        let mut batch_len = 0u64;
        for (&i, (hit, _)) in order.iter().zip(&resolved) {
            let (key, value) = &changes[i];
            match value {
                Some(blob) => batch_len += padded_len(blob.len()) as u64,
                None if matches!(hit, Some((_, k, _)) if k == key) => {
                    batch_len += padded_len(0) as u64
                }
                None => {}
            }
        }
        let prev_active = self.log.active;
        let (seg, start) = self.log.reserve(batch_len, seq)?;
        let rolled_seg = (seg != 0 && seg != prev_active).then_some((seg, prev_active));
        let mut buf: Vec<u8> = Vec::with_capacity(batch_len as usize);
        let mut ops: Vec<LeafOp> = Vec::with_capacity(order.len());
        let mut undo: Vec<(Key, Loc)> = Vec::with_capacity(order.len());
        let mut cached_writes: Vec<(Loc, Key, &[u8])> = Vec::with_capacity(order.len());
        let mut live_added = 0u64;
        let mut tomb_added = 0u64;
        for (&i, (hit, hash)) in order.iter().zip(&resolved) {
            let (key, value) = &changes[i];
            let prev = match hit {
                Some((_, k, loc)) if k == key => Some(*loc),
                _ => None,
            };
            let op_hit = hit.map(|(l, k, _)| (l, k));
            let off = start + buf.len() as u64;
            match value {
                Some(blob) => {
                    let n = encode_record(&mut buf, 0, key, seq, blob);
                    let loc = Loc::new(seg, off, n);
                    live_added += n as u64;
                    let h =
                        hash.ok_or_else(|| FlatStateError::corrupt("missing leaf hash for put"))?;
                    ops.push(LeafOp {
                        key: *key,
                        new: Some((h, loc)),
                        hit: op_hit,
                    });
                    undo.push((*key, prev.unwrap_or(Loc::NONE)));
                    cached_writes.push((loc, *key, blob.as_slice()));
                }
                None => {
                    let Some(prev) = prev else { continue };
                    tomb_added += encode_record(&mut buf, FLAG_TOMBSTONE, key, seq, &[]) as u64;
                    ops.push(LeafOp {
                        key: *key,
                        new: None,
                        hit: op_hit,
                    });
                    undo.push((*key, prev));
                }
            }
        }
        debug_assert_eq!(buf.len() as u64, batch_len);
        let end = start + batch_len;

        // New tree version in RAM (the previous one is untouched).
        let out = self.arena.apply(root, &ops);
        let root_hash = self.hash_of_root(out.root);
        if let Some(Some(expected)) = prechecked_expected_root {
            if expected != root_hash {
                self.rollback_apply(&out, rolled_seg);
                return Err(FlatStateError::RootMismatch {
                    seq,
                    expected,
                    actual: root_hash,
                });
            }
        }
        let header = match resolve_header(root_hash) {
            Ok(h) => h,
            Err(e) => {
                self.rollback_apply(&out, rolled_seg);
                return Err(e);
            }
        };
        let (prev_objects, prev_inner, prev_root_hash) =
            self.latest().map_or((0, 0, ZERO_HASH), |v| {
                (v.objects, v.inner_nodes, v.root_hash)
            });
        let (objects, inner_nodes) = out.counts(prev_objects, prev_inner);

        // Records, then journal entry, then fsync.
        let entry = Entry {
            kind: KIND_LEDGER,
            flags: 0,
            seq,
            prev_seq,
            root: root_hash,
            prev_root: prev_root_hash,
            objects,
            inner_nodes,
            start: (seg, start),
            end: (seg, end),
            header: header.clone(),
            undo,
        };
        let journal_mark = self.journal.len;
        let sync_now = match self.cfg.sync {
            SyncMode::PerLedger => true,
            SyncMode::EveryN(n) => self.since_sync + 1 >= n.max(1),
            SyncMode::Never => false,
        };
        let written = (|| -> Result<(), FlatStateError> {
            if !buf.is_empty() {
                self.log.write_at(seg, start, &buf)?;
            }
            if sync_now {
                self.log.sync_dirty()?;
            }
            self.journal.append(&entry)?;
            if sync_now {
                self.journal.sync()?;
            }
            Ok(())
        })();
        if let Err(e) = written {
            self.rollback_apply(&out, rolled_seg);
            if rolled_seg.is_none() && !buf.is_empty() {
                if let Some(s) = self.log.seg(seg) {
                    if let Err(trunc_err) = s.file().set_len(start) {
                        eprintln!(
                            "xrpl-bonneville: rollback failed to truncate segment {seg} to {start}: {trunc_err}"
                        );
                    }
                }
            }
            // Cut the entry off again so a later restart cannot adopt a ledger
            // whose commit was reported as failed.
            self.journal.len = journal_mark;
            if let Err(trunc_err) = self.journal.truncate_to_len() {
                eprintln!(
                    "xrpl-bonneville: rollback failed to truncate journal to {journal_mark}: {trunc_err}"
                );
            }
            return Err(e);
        }
        self.since_sync = if sync_now { 0 } else { self.since_sync + 1 };

        // Write-through newly committed live records into the hot-record cache so
        // the next ledger's reads of hot accounts/AMM pools/directories hit RAM.
        for (loc, key, blob) in cached_writes {
            self.log.cache_put_live(loc, key, blob);
        }

        // Publish.
        if batch_len > 0 {
            let s = self.log.seg_mut(seg).ok_or_else(|| {
                FlatStateError::corrupt(format!("reserved segment {seg} missing"))
            })?;
            s.len = end;
            s.live_bytes += live_added;
            s.tomb_bytes += tomb_added;
        }
        self.publish_update(seq, out, root_hash, objects, inner_nodes, header);

        self.since_checkpoint += 1;
        if self.cfg.checkpoint_every > 0
            && self.since_checkpoint >= self.cfg.checkpoint_every
            && !self.compaction_commit_in_flight.load(Ordering::Acquire)
        {
            self.checkpoint()?;
        }
        Ok(root_hash)
    }

    // ---- bulk_load ----------------------------------------------------------

    /// Loads a complete ledger state into an empty store. `sorted` must yield
    /// `(key, blob)` strictly ascending by key. Streaming: memory use does not
    /// depend on the number of objects beyond the tree itself. Returns the state
    /// root, which is checked against `header_raw` the same way
    /// [`FlatState::apply_ledger`] does. Ends with a checkpoint.
    ///
    /// On any error the store is reset to empty.
    pub fn bulk_load<I: Iterator<Item = (Key, Vec<u8>)>>(
        &mut self,
        seq: u32,
        header_raw: &[u8],
        sorted: I,
    ) -> Result<Hash, FlatStateError> {
        if !self.versions.is_empty() {
            return Err(FlatStateError::invalid("bulk_load requires an empty store"));
        }
        if seq == 0 {
            return Err(FlatStateError::invalid("ledger sequence 0 is reserved"));
        }
        let expected_root = check_header(seq, header_raw)?;
        let root_hash = match self.bulk_load_inner(seq, header_raw, expected_root, sorted) {
            Ok(root_hash) => root_hash,
            Err(err) => {
                // Best effort: leave an empty, usable store behind.
                let _ = self.reset_empty();
                return Err(err);
            }
        };
        // KIND_BASE is already durable and published; a follow-up checkpoint failure
        // must not wipe the committed base ledger.
        if !self.compaction_commit_in_flight.load(Ordering::Acquire) {
            self.checkpoint()?;
        } else {
            self.since_checkpoint = self.cfg.checkpoint_every;
        }
        Ok(root_hash)
    }

    /// Resets any existing store state (for example, a genesis `#1` bootstrap
    /// ledger or a stale pre-gap tip) and streams a full sorted ledger snapshot
    /// across as many segments as needed via [`Self::bulk_load`].
    pub fn reseed_bulk_load<I: Iterator<Item = (Key, Vec<u8>)>>(
        &mut self,
        seq: u32,
        header_raw: &[u8],
        sorted: I,
    ) -> Result<Hash, FlatStateError> {
        if !self.versions.is_empty() {
            self.reset_empty()?;
        }
        self.bulk_load(seq, header_raw, sorted)
    }

    fn bulk_load_inner<I: Iterator<Item = (Key, Vec<u8>)>>(
        &mut self,
        seq: u32,
        header_raw: &[u8],
        expected_root: Option<Hash>,
        mut sorted: I,
    ) -> Result<Hash, FlatStateError> {
        let durable = self.durable();
        self.journal.append(&Entry {
            kind: KIND_BULK_START,
            flags: 0,
            seq,
            prev_seq: 0,
            root: ZERO_HASH,
            prev_root: ZERO_HASH,
            objects: 0,
            inner_nodes: 0,
            start: (0, 0),
            end: (0, 0),
            header: Vec::new(),
            undo: Vec::new(),
        })?;
        if durable {
            self.journal.sync()?;
        }

        let mut seg = self.log.create_segment(seq)?;
        self.log.active = seg;
        let start = (seg, SEG_HEADER_LEN);
        let mut off = SEG_HEADER_LEN; // next record offset in `seg`
        let mut flushed = SEG_HEADER_LEN; // file offset of buf[0]
        let mut seg_live = 0u64;
        let mut buf: Vec<u8> = Vec::with_capacity(BULK_WRITE_BUF + (1 << 16));
        let mut builder = BulkBuilder::new();
        let mut batch: Vec<(Key, Vec<u8>)> = Vec::with_capacity(BULK_BATCH);
        let segment_bytes = self.log.segment_bytes;

        loop {
            batch.clear();
            let mut bytes = 0usize;
            while batch.len() < BULK_BATCH && bytes < BULK_BATCH_BYTES {
                match sorted.next() {
                    Some(item) => {
                        bytes += item.1.len();
                        batch.push(item);
                    }
                    None => break,
                }
            }
            if batch.is_empty() {
                break;
            }
            let mut prev = builder.last_key().copied();
            for (key, blob) in &batch {
                if prev.is_some_and(|p| *key <= p) {
                    return Err(FlatStateError::invalid(
                        "bulk_load input is not strictly ascending by key",
                    ));
                }
                if blob.is_empty() || blob.len() > MAX_BLOB_LEN {
                    return Err(FlatStateError::invalid(format!(
                        "object blob of {} bytes is not storable",
                        blob.len()
                    )));
                }
                prev = Some(*key);
            }
            let hashes: Vec<Hash> = batch
                .par_iter()
                .with_min_len(64)
                .map(|(key, blob)| compute_leaf_hash(SHAMapKind::State, key, blob))
                .collect();
            for ((key, blob), hash) in batch.iter().zip(&hashes) {
                let n = padded_len(blob.len());
                if off + n as u64 > segment_bytes && off > SEG_HEADER_LEN {
                    // Seal this segment and continue in a fresh one.
                    self.log.write_at(seg, flushed, &buf)?;
                    buf.clear();
                    let s = self.log.seg_mut(seg).ok_or_else(|| {
                        FlatStateError::corrupt(format!("bulk segment {seg} missing"))
                    })?;
                    s.len = off;
                    s.live_bytes = seg_live;
                    seg = self.log.create_segment(seq)?;
                    self.log.active = seg;
                    off = SEG_HEADER_LEN;
                    flushed = SEG_HEADER_LEN;
                    seg_live = 0;
                }
                if off + n as u64 >= MAX_SEGMENT_BYTES {
                    return Err(FlatStateError::Limit(format!(
                        "record of {n} bytes does not fit a segment"
                    )));
                }
                encode_record(&mut buf, 0, key, seq, blob);
                let leaf = self.arena.alloc_leaf(hash, Loc::new(seg, off, n));
                builder.push(&mut self.arena, *key, leaf);
                off += n as u64;
                seg_live += n as u64;
                if buf.len() >= BULK_WRITE_BUF {
                    self.log.write_at(seg, flushed, &buf)?;
                    flushed += buf.len() as u64;
                    buf.clear();
                }
            }
        }
        self.log.write_at(seg, flushed, &buf)?;
        drop(buf);
        let s = self
            .log
            .seg_mut(seg)
            .ok_or_else(|| FlatStateError::corrupt(format!("bulk segment {seg} missing")))?;
        s.len = off;
        s.live_bytes = seg_live;

        let built = builder.finish(&mut self.arena)?;
        let root_hash = self.hash_of_root(built.root);
        if let Some(expected) = expected_root {
            if expected != root_hash {
                return Err(FlatStateError::RootMismatch {
                    seq,
                    expected,
                    actual: root_hash,
                });
            }
        }

        if durable {
            self.log.sync_dirty()?;
        }
        self.journal.append(&Entry {
            kind: KIND_BASE,
            flags: 0,
            seq,
            prev_seq: 0,
            root: root_hash,
            prev_root: ZERO_HASH,
            objects: built.leaves,
            inner_nodes: built.inner,
            start,
            end: (seg, off),
            header: header_raw.to_vec(),
            undo: Vec::new(),
        })?;
        if durable {
            self.journal.sync()?;
            sync_dir(&self.cfg.dir)?;
        }

        self.publish_base(seq, built, root_hash, header_raw.to_vec());
        Ok(root_hash)
    }

    fn index_everything_into(arena: &Arena, index: &mut HashIndex) {
        index.clear();
        index.reserve(
            arena,
            arena.live_inner() as usize,
            arena.leaves.live() as usize,
        );
        arena.for_each_inner(|n| index.insert_inner(arena, n));
        arena.for_each_leaf(|l| index.insert_leaf(arena, l));
    }

    /// Puts every allocated node into the by-hash index ([`HashIndexMode::Full`]).
    #[allow(dead_code)]
    pub(crate) fn index_everything(&mut self) {
        let mut guard = self.lookup.write().unwrap_or_else(|e| e.into_inner());
        Self::index_everything_into(&self.arena, &mut guard.index);
        guard.arena = Arc::new(self.arena.snapshot());
        guard.segments = self.log.snapshot();
    }

    /// Throws away all state, checkpoint, and log segments, leaving an empty store.
    pub(crate) fn reset_empty(&mut self) -> Result<(), FlatStateError> {
        let durable = self.durable();
        // Rewrite the journal with a KIND_BULK_START marker first so a crash after
        // removing checkpoint.bin or any segment still recovers cleanly as empty.
        let marker = Entry {
            kind: KIND_BULK_START,
            flags: 0,
            seq: 0,
            prev_seq: 0,
            root: ZERO_HASH,
            prev_root: ZERO_HASH,
            objects: 0,
            inner_nodes: 0,
            start: (0, 0),
            end: (0, 0),
            header: Vec::new(),
            undo: Vec::new(),
        };
        self.journal.rewrite(&[marker], durable)?;
        self.arena.clear();
        self.compaction_gen = self.compaction_gen.wrapping_add(1);
        self.versions.clear();
        {
            let mut guard = self.lookup.write().unwrap_or_else(|e| e.into_inner());
            guard.index.clear();
            guard.latest_snapshot = None;
            guard.arena = Arc::new(self.arena.snapshot());
        }
        remove_if_exists(&self.cfg.dir.join(CHECKPOINT_FILE))?;
        crate::checkpoint::remove_state_checkpoint_tmps(&self.cfg.dir);
        crate::compact::remove_compact_tmps(&self.cfg.dir);
        crate::log::remove_rollback_tmps(&self.cfg.dir);
        for id in self.log.ids() {
            self.log.remove_segment(id)?;
        }
        self.log.forget_all();
        for (_, path, _) in list_segment_files(&self.cfg.dir)? {
            remove_if_exists(&path)?;
        }
        self.pending_undo_remap.clear();
        self.pending_ranges_stale = false;
        self.refresh_lookup_snapshot();
        if durable {
            sync_dir(&self.cfg.dir)?;
        }
        self.checkpoint_seq = None;
        self.checkpoint_epoch = None;
        self.checkpoint_bytes = 0;
        self.journal.rewrite(&[], durable)?;
        self.since_checkpoint = 0;
        self.since_sync = 0;
        Ok(())
    }
}

impl NodeId {
    /// The root position.
    #[must_use]
    pub const fn root() -> Self {
        Self {
            depth: 0,
            path: [0u8; 32],
        }
    }

    /// The position at `depth` (`0..=64`) on the way to `key` (nibbles past
    /// `depth` are cleared, as `rippled`'s `SHAMapNodeID::createID` does).
    #[must_use]
    pub fn new(depth: u8, key: &Key) -> Self {
        let depth = depth.min(64);
        Self {
            depth,
            path: mask_key(usize::from(depth), key),
        }
    }

    /// The child position on `branch` (`0..16`), or `None` at depth 64 or for a
    /// branch out of range.
    #[must_use]
    pub fn child(&self, branch: u8) -> Option<Self> {
        if self.depth >= 64 || branch >= 16 {
            return None;
        }
        let mut path = self.path;
        crate::util::set_nibble(&mut path, usize::from(self.depth), usize::from(branch));
        Some(Self {
            depth: self.depth + 1,
            path,
        })
    }

    /// `true` if `depth <= 64` and no bits are set below `depth`
    /// (`rippled`'s `deserializeSHAMapNodeID` acceptance rule).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.depth <= 64 && mask_key(usize::from(self.depth), &self.path) == self.path
    }

    /// The 33-byte wire form: `path || depth`.
    #[must_use]
    pub fn to_wire(&self) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[..32].copy_from_slice(&self.path);
        out[32] = self.depth;
        out
    }

    /// Parses the 33-byte wire form; `None` if malformed.
    #[must_use]
    pub fn from_wire(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 33 {
            return None;
        }
        let id = Self {
            depth: bytes[32],
            path: bytes[..32].try_into().ok()?,
        };
        id.is_valid().then_some(id)
    }
}

// `FlatState` must be shareable across threads for concurrent reads.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<FlatState>();
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_header_supports_raw_prefixed_and_hashed() {
        let mut raw = vec![0u8; xrpl_shamap::LEDGER_HEADER_RAW_LEN];
        raw[0..4].copy_from_slice(&42u32.to_be_bytes());
        raw[76..108].copy_from_slice(&[0xAB; 32]);
        assert_eq!(parse_header(&raw), Some((42, [0xAB; 32])));

        let mut prefixed = Vec::with_capacity(xrpl_shamap::LEDGER_HEADER_PREFIXED_LEN);
        prefixed.extend_from_slice(b"LWR\0");
        prefixed.extend_from_slice(&raw);
        assert_eq!(parse_header(&prefixed), Some((42, [0xAB; 32])));

        let mut bad_prefix = prefixed.clone();
        bad_prefix[0] = b'X';
        assert_eq!(parse_header(&bad_prefix), None);

        let mut hashed = raw.clone();
        hashed.extend_from_slice(&[0x11; 32]);
        assert_eq!(parse_header(&hashed), Some((42, [0xAB; 32])));
    }

    #[test]
    fn apply_ledger_rollback_removes_rolled_empty_segment_on_root_mismatch() {
        let dir =
            std::env::temp_dir().join(format!("bonneville-rollback-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::Never;
        cfg.segment_bytes = 4096;
        let mut st = FlatState::create(cfg).unwrap();

        let blob = vec![0x55u8; 3000];
        st.apply_ledger(1, &[], &[([1u8; 32], Some(blob.clone()))])
            .unwrap();
        let active_before = st.log.active;
        assert_ne!(active_before, 0);
        assert_eq!(st.log.ids().len(), 1);

        // Build a 122-byte LWR\0-prefixed header with a wrong account_hash and a batch
        // large enough to roll to a new segment.
        let mut bad_hdr = vec![0u8; xrpl_shamap::LEDGER_HEADER_PREFIXED_LEN];
        bad_hdr[0..4].copy_from_slice(b"LWR\0");
        bad_hdr[4..8].copy_from_slice(&2u32.to_be_bytes());
        bad_hdr[80..112].copy_from_slice(&[0xFF; 32]);

        let err = st
            .apply_ledger(2, &bad_hdr, &[([2u8; 32], Some(blob))])
            .unwrap_err();
        assert!(matches!(err, FlatStateError::RootMismatch { seq: 2, .. }));
        assert_eq!(st.log.active, active_before);
        assert_eq!(st.log.ids().len(), 1);
        assert_eq!(list_segment_files(&dir).unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn preview_root_visit_leaves_and_node_by_hash_prefixed() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville-preview-visit-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::Never;
        cfg.hash_index = HashIndexMode::Full;
        let mut st = FlatState::create(cfg).unwrap();

        let k1 = [0x10u8; 32];
        let k2 = [0x20u8; 32];
        let k3 = [0x30u8; 32];
        let v1 = vec![0xAA; 40];
        let v2 = vec![0xBB; 48];
        let v3 = vec![0xCC; 36];

        let r1 = st
            .apply_ledger(1, &[], &[(k1, Some(v1.clone())), (k2, Some(v2.clone()))])
            .unwrap();

        // Preview ledger 2 (modify k2, insert k3, delete k1) without mutating seq 1.
        let changes = vec![(k1, None), (k2, Some(v3.clone())), (k3, Some(v1.clone()))];
        let preview_r2 = st.preview_root_at(1, &changes).unwrap().unwrap();
        assert_eq!(st.latest_seq(), 1);
        assert_eq!(st.root_hash(), r1);

        // Committing the exact same changes produces the exact previewed root.
        let actual_r2 = st.apply_ledger(2, &[], &changes).unwrap();
        assert_eq!(actual_r2, preview_r2);

        // visit_leaves_at yields leaves in strictly ascending key order.
        let mut leaves = Vec::new();
        assert!(st
            .visit_leaves_at(2, |k, v| {
                leaves.push((k, v));
                Ok(())
            })
            .unwrap());
        assert_eq!(leaves, vec![(k2, v3), (k3, v1)]);

        // node_by_hash_prefixed returns a valid MIN\0 root node that decodes cleanly.
        let root_prefixed = st.node_by_hash_prefixed(&actual_r2).unwrap().unwrap();
        assert!(root_prefixed.starts_with(b"MIN\0"));
        let decoded = xrpl_shamap::DecodedNode::from_prefixed_bytes(&root_prefixed).unwrap();
        assert_eq!(decoded.hash(), actual_r2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_ledger_rollback_truncates_existing_segment_on_journal_error() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville-seg-truncate-rollback-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::PerLedger;
        cfg.segment_bytes = 64 * 1024;
        let mut st = FlatState::create(cfg.clone()).unwrap();

        st.apply_ledger(1, &[], &[([1u8; 32], Some(vec![0x11; 128]))])
            .unwrap();
        let active_id = st.log.active;
        let start_len = st.log.seg(active_id).unwrap().len;

        // Force journal.append to fail with EINVAL after segment write_at succeeds.
        let orig_journal_len = st.journal.len;
        st.journal.len = u64::MAX;
        let err = st
            .apply_ledger(2, &[], &[([2u8; 32], Some(vec![0x22; 256]))])
            .unwrap_err();
        assert!(matches!(err, FlatStateError::Io(_)));
        let disk_len = st
            .log
            .seg(active_id)
            .unwrap()
            .file()
            .metadata()
            .unwrap()
            .len();
        assert_eq!(disk_len, start_len, "uncommitted bytes must be truncated");

        // Restore journal length and verify normal commits and reopen still succeed.
        st.journal.len = orig_journal_len;
        let r2 = st
            .apply_ledger(2, &[], &[([2u8; 32], Some(vec![0x22; 256]))])
            .unwrap();
        drop(st);
        let reopened = FlatState::open(cfg).unwrap();
        assert_eq!(reopened.latest_seq(), 2);
        assert_eq!(reopened.root_hash(), r2);
        reopened.verify_all().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reset_empty_and_mid_reset_crash_recover_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville-reset-empty-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::PerLedger;
        let mut st = FlatState::create(cfg.clone()).unwrap();

        st.apply_ledger(1, &[], &[([1u8; 32], Some(vec![0xAA; 64]))])
            .unwrap();
        st.checkpoint().unwrap();

        // Simulate a crash mid-reset: journal has KIND_BULK_START, checkpoint.bin is
        // removed, but a segment file with records is still on disk.
        let marker = Entry {
            kind: KIND_BULK_START,
            flags: 0,
            seq: 0,
            prev_seq: 0,
            root: ZERO_HASH,
            prev_root: ZERO_HASH,
            objects: 0,
            inner_nodes: 0,
            start: (0, 0),
            end: (0, 0),
            header: Vec::new(),
            undo: Vec::new(),
        };
        st.journal.rewrite(&[marker], true).unwrap();
        remove_if_exists(&dir.join(CHECKPOINT_FILE)).unwrap();
        assert!(!list_segment_files(&dir).unwrap().is_empty());
        drop(st);

        let mut recovered = FlatState::open(cfg.clone()).unwrap();
        assert_eq!(recovered.latest_seq(), 0);
        assert!(list_segment_files(&dir).unwrap().is_empty());

        // Normal reset_empty leaves a clean empty store that reopens empty.
        recovered
            .apply_ledger(1, &[], &[([2u8; 32], Some(vec![0xBB; 64]))])
            .unwrap();
        recovered.checkpoint().unwrap();
        recovered.reset_empty().unwrap();
        assert_eq!(recovered.latest_seq(), 0);
        assert!(list_segment_files(&dir).unwrap().is_empty());
        drop(recovered);

        let reopened = FlatState::open(cfg).unwrap();
        assert_eq!(reopened.latest_seq(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_latest_ledger_recovery_checkpoint_and_log_rebuild() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville-replace-latest-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::PerLedger;
        cfg.retention = 4;
        cfg.checkpoint_every = 0;

        let k1 = [0x01u8; 32];
        let k2 = [0x02u8; 32];

        // Part A: replace_latest_ledger at oldest seq, followed by checkpoint, compaction,
        // and log-rebuild history restoration across the duplicate seq.
        let mut st = FlatState::create(cfg.clone()).unwrap();
        let _r1a = st
            .apply_ledger(
                1,
                &[],
                &[(k1, Some(vec![0x10; 64])), (k2, Some(vec![0x20; 64]))],
            )
            .unwrap();
        let r1b = st
            .replace_latest_ledger(1, &[], &[(k1, Some(vec![0x11; 64]))])
            .unwrap();
        let r2 = st
            .apply_ledger(2, &[], &[(k2, Some(vec![0x22; 64]))])
            .unwrap();
        st.checkpoint().unwrap();
        st.compact_with(crate::CompactOptions {
            force_all: true,
            ..crate::CompactOptions::default()
        })
        .unwrap();
        drop(st);

        remove_if_exists(&dir.join(CHECKPOINT_FILE)).unwrap();
        let reopened = FlatState::open(cfg.clone()).unwrap();
        assert_eq!(reopened.latest_seq(), 2);
        assert_eq!(reopened.root_hash(), r2);
        assert_eq!(reopened.root_at(1), Some(r1b));
        assert_eq!(reopened.recovery_report().restored_ledgers, 2);
        reopened.verify_all().unwrap();
        drop(reopened);

        // Part B: checkpoint recovery when ckpt_idx is None and a replacement entry at
        // ckpt_seq follows in the journal.
        let _ = std::fs::remove_dir_all(&dir);
        let mut st = FlatState::create(cfg.clone()).unwrap();
        let _r1a = st
            .apply_ledger(1, &[], &[(k1, Some(vec![0x30; 64]))])
            .unwrap();
        st.checkpoint().unwrap();
        // Drop the checkpoint's own entry from the journal so ckpt_idx is None.
        st.journal.rewrite(&[], true).unwrap();
        let r1b = st
            .replace_latest_ledger(1, &[], &[(k1, Some(vec![0x31; 64]))])
            .unwrap();
        drop(st);

        let reopened = FlatState::open(cfg).unwrap();
        assert_eq!(reopened.latest_seq(), 1);
        assert_eq!(reopened.root_hash(), r1b);
        assert_eq!(reopened.recovery_report().replayed_ledgers, 1);
        reopened.verify_all().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_node_lookup_handle_across_apply_and_compaction() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Mutex;

        let dir = std::env::temp_dir().join(format!(
            "bonneville-concurrent-lookup-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::Never;
        cfg.hash_index = HashIndexMode::Full;
        cfg.retention = 8;
        cfg.segment_bytes = 4096;
        cfg.checkpoint_every = 0;

        let mut st = FlatState::create(cfg).unwrap();
        let k_static = [0x10u8; 32];
        let v_static = vec![0xABu8; 96];
        let leaf_static_hash = compute_leaf_hash(SHAMapKind::State, &k_static, &v_static);

        let k_mut = [0x20u8; 32];
        let r1 = st
            .apply_ledger(
                1,
                &[],
                &[
                    (k_static, Some(v_static.clone())),
                    (k_mut, Some(vec![0x01u8; 96])),
                ],
            )
            .unwrap();

        let handle = st.node_lookup_handle();
        let flat = Arc::new(Mutex::new(st));

        // 1. Verify lookups succeed while Mutex<FlatState> is held by another thread,
        //    and return exact MIN\0 and MLN\0 bytes.
        {
            let _held_guard = flat.lock().unwrap();
            let h = handle.clone();
            let v_expected = v_static.clone();
            std::thread::spawn(move || {
                let root_bytes = h.node_by_hash_prefixed(&r1).unwrap().unwrap();
                assert_eq!(&root_bytes[..4], b"MIN\0");
                assert_eq!(root_bytes.len(), 4 + 16 * 32);
                let mut children = [[0u8; 32]; 16];
                for (i, slot) in children.iter_mut().enumerate() {
                    slot.copy_from_slice(&root_bytes[4 + i * 32..4 + (i + 1) * 32]);
                }
                assert_eq!(xrpl_shamap::compute_inner_hash(&children), r1);

                let leaf_bytes = h.node_by_hash_prefixed(&leaf_static_hash).unwrap().unwrap();
                assert_eq!(&leaf_bytes[..4], b"MLN\0");
                assert_eq!(&leaf_bytes[4..4 + v_expected.len()], v_expected.as_slice());
                assert_eq!(&leaf_bytes[4 + v_expected.len()..], &k_static);
            })
            .join()
            .unwrap();
        }

        // 2. Hammer NodeLookupHandle from 6 reader threads concurrently across
        //    apply_ledger and two-phase compaction commits.
        let stop = Arc::new(AtomicBool::new(false));
        let mut readers = Vec::new();
        for _ in 0..6 {
            let h = handle.clone();
            let stop_flag = Arc::clone(&stop);
            let v_expected = v_static.clone();
            readers.push(std::thread::spawn(move || {
                let mut hits = 0usize;
                while !stop_flag.load(Ordering::Relaxed) {
                    let leaf_bytes = h
                        .node_by_hash_prefixed(&leaf_static_hash)
                        .expect("leaf lookup must not error")
                        .expect("static leaf must remain indexed");
                    assert_eq!(&leaf_bytes[..4], b"MLN\0");
                    assert_eq!(&leaf_bytes[4..4 + v_expected.len()], v_expected.as_slice());
                    assert_eq!(&leaf_bytes[4 + v_expected.len()..], &k_static);

                    if let Some(root_bytes) = h.node_by_hash_prefixed(&r1).unwrap() {
                        assert_eq!(&root_bytes[..4], b"MIN\0");
                        assert_eq!(root_bytes.len(), 4 + 16 * 32);
                    }
                    hits += 1;
                }
                assert!(hits > 0);
            }));
        }

        let mut latest_root = r1;
        for seq in 2..=20u32 {
            let mut guard = flat.lock().unwrap();
            let mut changes = vec![(k_mut, Some(vec![seq as u8; 512]))];
            let mut k_extra = [0x30u8; 32];
            k_extra[31] = seq as u8;
            changes.push((k_extra, Some(vec![seq as u8; 512])));
            latest_root = guard.apply_ledger(seq, &[], &changes).unwrap();
            if seq == 12 {
                if let Some(job) = guard
                    .begin_compaction(crate::CompactOptions {
                        force_all: true,
                        ..crate::CompactOptions::default()
                    })
                    .unwrap()
                {
                    drop(guard);
                    let output = job.execute().unwrap();
                    let mut guard = flat.lock().unwrap();
                    guard.commit_compaction(output).unwrap();
                }
            }
        }

        stop.store(true, Ordering::Relaxed);
        for t in readers {
            t.join().unwrap();
        }

        // Latest root and static leaf must be visible via handle after all commits & compaction.
        let latest_root_bytes = handle.node_by_hash_prefixed(&latest_root).unwrap().unwrap();
        assert_eq!(&latest_root_bytes[..4], b"MIN\0");
        assert_eq!(latest_root_bytes.len(), 4 + 16 * 32);
        let static_leaf_bytes = handle
            .node_by_hash_prefixed(&leaf_static_hash)
            .unwrap()
            .unwrap();
        assert_eq!(&static_leaf_bytes[..4], b"MLN\0");
        assert_eq!(
            &static_leaf_bytes[4..4 + v_static.len()],
            v_static.as_slice()
        );
        assert_eq!(&static_leaf_bytes[4 + v_static.len()..], &k_static);

        drop(flat);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn realistic_delta_benchmark_and_root_equivalence() {
        use std::time::Instant;

        fn det_key(seed: u64) -> Key {
            let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
            let mut k = [0u8; 32];
            for chunk in k.as_chunks_mut::<8>().0 {
                x ^= x >> 12;
                x ^= x << 25;
                x ^= x >> 27;
                chunk.copy_from_slice(&x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_be_bytes());
            }
            k
        }

        // 1. Exact bit-for-bit Merkle root equivalence against reference SHAMap across
        //    multi-level parallel updates, inserts, and deletes.
        let eq_dir =
            std::env::temp_dir().join(format!("bonneville-opt1-equiv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&eq_dir);
        let mut eq_cfg = FlatStateConfig::new(&eq_dir);
        eq_cfg.sync = SyncMode::Never;
        eq_cfg.hash_index = HashIndexMode::Full;
        eq_cfg.retention = 4;
        eq_cfg.checkpoint_every = 0;

        let mut eq_st = FlatState::create(eq_cfg).unwrap();
        let mut reference = xrpl_shamap::SHAMap::new(SHAMapKind::State);
        let mut base_items: Vec<(Key, Vec<u8>)> = (0..1_000u64)
            .map(|i| (det_key(i), vec![(i & 0xFF) as u8; 160]))
            .collect();
        base_items.sort_unstable_by_key(|(k, _)| *k);
        for (k, v) in &base_items {
            reference.insert(*k, v.clone()).unwrap();
        }
        let r0 = eq_st.bulk_load(1, &[], base_items.iter().cloned()).unwrap();
        assert_eq!(r0, reference.root_hash());

        for step in 0..6u32 {
            let mut changes = Vec::with_capacity(200);
            // 140 updates
            for j in 0..140u64 {
                let idx = ((step as u64 * 137 + j * 7) % base_items.len() as u64) as usize;
                let k = base_items[idx].0;
                let v = vec![(step as u8).wrapping_add(j as u8); 180];
                reference.update(k, v.clone()).unwrap();
                changes.push((k, Some(v)));
            }
            // 30 inserts
            for j in 0..30u64 {
                let k = det_key(10_000 + step as u64 * 100 + j);
                let v = vec![0x77; 140];
                reference.insert(k, v.clone()).unwrap();
                changes.push((k, Some(v)));
            }
            // 20 deletes (distinct from updates)
            for j in 0..20u64 {
                let k = det_key(10_000 + step.saturating_sub(1) as u64 * 100 + j);
                if step > 0 {
                    assert!(reference.delete(&k));
                    changes.push((k, None));
                }
            }
            // Deduplicate in case of overlap
            changes.sort_unstable_by_key(|(k, _)| *k);
            changes.dedup_by_key(|(k, _)| *k);

            let actual = eq_st.apply_ledger(2 + step, &[], &changes).unwrap();
            assert_eq!(
                actual,
                reference.root_hash(),
                "root hash mismatch at step {step}"
            );
        }
        drop(eq_st);
        let _ = std::fs::remove_dir_all(&eq_dir);

        // 2. Realistic Mainnet-like delta timing benchmark (50k objects, retention full,
        //    HashIndexMode::Full, 150 state changes per ledger, RecordCache warmed).
        let bench_dir =
            std::env::temp_dir().join(format!("bonneville-opt1-bench-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&bench_dir);
        let mut cfg = FlatStateConfig::new(&bench_dir);
        cfg.sync = SyncMode::Never;
        cfg.hash_index = HashIndexMode::Full;
        cfg.retention = 8;
        cfg.checkpoint_every = 0;

        let mut st = FlatState::create(cfg).unwrap();
        let n_base = 50_000u64;
        let mut items: Vec<(Key, Vec<u8>)> = (0..n_base)
            .map(|i| (det_key(i), vec![(i & 0xFF) as u8; 200]))
            .collect();
        items.sort_unstable_by_key(|(k, _)| *k);
        st.bulk_load(1, &[], items.iter().cloned()).unwrap();

        let make_delta = |step: u32| -> Vec<(Key, Option<Vec<u8>>)> {
            let mut changes = Vec::with_capacity(150);
            for j in 0..120u64 {
                let idx = ((step as u64 * 997 + j * 31) % n_base) as usize;
                changes.push((
                    items[idx].0,
                    Some(vec![(step as u8).wrapping_add(j as u8); 200]),
                ));
            }
            for j in 0..20u64 {
                let k = det_key(1_000_000 + step as u64 * 100 + j);
                changes.push((k, Some(vec![0xAB; 180])));
            }
            if step > 0 {
                for j in 0..10u64 {
                    let k = det_key(1_000_000 + (step - 1) as u64 * 100 + j);
                    changes.push((k, None));
                }
            }
            changes.sort_unstable_by_key(|(k, _)| *k);
            changes.dedup_by_key(|(k, _)| *k);
            changes
        };

        // Warm up retention window so drop_oldest_inner fires on every measured ledger.
        for step in 0..8u32 {
            let changes = make_delta(step);
            st.apply_ledger(2 + step, &[], &changes).unwrap();
        }

        let measured = 20u32;
        let mut total_apply = std::time::Duration::ZERO;
        for step in 8..(8 + measured) {
            let changes = make_delta(step);
            // Simulate tx execution warming RecordCache via StateSnapshot::get.
            if let Some(snap) = st.snapshot() {
                for (k, v) in &changes {
                    if v.is_some() {
                        let _ = snap.get(k).unwrap();
                    }
                }
            }
            let t0 = Instant::now();
            st.apply_ledger(2 + step, &[], &changes).unwrap();
            total_apply += t0.elapsed();
        }
        eprintln!(
            "bonneville apply_ledger (50k tree, Full index, 150 ops, cache-warm): {measured} ledgers in {:?} ({:.2} ms/ledger)",
            total_apply,
            total_apply.as_secs_f64() * 1000.0 / f64::from(measured)
        );

        drop(st);
        let _ = std::fs::remove_dir_all(&bench_dir);
    }

    #[test]
    fn cache_stats_and_live_leaf_count() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville-cache-stats-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::Never;
        let mut st = FlatState::create(cfg).unwrap();

        assert_eq!(st.live_leaf_count(), 0);
        let (hits, misses, len, cap) = st.cache_stats();
        assert_eq!((hits, misses, len), (0, 0, 0));
        assert!(cap > 0);

        let k1 = [0x01u8; 32];
        let k2 = [0x02u8; 32];
        st.apply_ledger(
            1,
            &[],
            &[(k1, Some(vec![0xAA; 64])), (k2, Some(vec![0xBB; 64]))],
        )
        .unwrap();
        assert_eq!(st.live_leaf_count(), 2);

        let snap = st.snapshot().unwrap();
        assert_eq!(snap.get(&k1).unwrap().as_deref(), Some(&[0xAA; 64][..]));
        assert_eq!(st.cache_stats(), (1, 0, 2, cap));
        assert_eq!(snap.get(&k2).unwrap().as_deref(), Some(&[0xBB; 64][..]));
        assert_eq!(st.cache_stats(), (2, 0, 2, cap));
        drop(snap);
        drop(st);

        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::Never;
        let st = FlatState::open(cfg).unwrap();
        let snap = st.snapshot().unwrap();
        assert_eq!(snap.get(&k1).unwrap().as_deref(), Some(&[0xAA; 64][..]));
        assert_eq!(st.cache_stats(), (0, 1, 1, cap));
        assert_eq!(snap.get(&k1).unwrap().as_deref(), Some(&[0xAA; 64][..]));
        assert_eq!(st.cache_stats(), (1, 1, 1, cap));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_ledger_with_header_commits_single_pass_and_rolls_back_on_mismatch() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville-apply-with-header-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::Never;
        let mut st = FlatState::create(cfg).unwrap();

        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        st.apply_ledger(1, &[], &[(k1, Some(vec![0xAA; 32]))])
            .unwrap();

        let changes = vec![(k1, Some(vec![0xBB; 32])), (k2, Some(vec![0xCC; 48]))];
        let expected_root = st.preview_root_at(1, &changes).unwrap().unwrap();

        // Build a canonical 118-byte ledger header with seq=2 and account_hash=root.
        let make_header = |seq: u32, account_hash: Hash| -> Vec<u8> {
            let mut h = vec![0u8; 118];
            h[0..4].copy_from_slice(&seq.to_be_bytes());
            h[76..108].copy_from_slice(&account_hash);
            h
        };

        // Bad header root must roll back cleanly without advancing latest_seq.
        let bad = st.apply_ledger_with_header(2, &changes, |_| make_header(2, [0xFF; 32]));
        assert!(matches!(
            bad,
            Err(FlatStateError::RootMismatch { seq: 2, .. })
        ));
        assert_eq!(st.latest_seq(), 1);
        assert_eq!(st.get(&k1).unwrap().as_deref(), Some(&[0xAA; 32][..]));
        assert_eq!(st.get(&k2).unwrap(), None);

        // Matching header commits in one pass with identical state root.
        let committed_root = st
            .apply_ledger_with_header(2, &changes, |root| make_header(2, root))
            .unwrap();
        assert_eq!(committed_root, expected_root);
        assert_eq!(st.latest_seq(), 2);
        assert_eq!(st.root_hash(), expected_root);
        assert_eq!(st.get(&k1).unwrap().as_deref(), Some(&[0xBB; 32][..]));
        assert_eq!(st.get(&k2).unwrap().as_deref(), Some(&[0xCC; 48][..]));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshots_at_shares_single_arena_snapshot_across_retained_versions() {
        for mode in [HashIndexMode::Off, HashIndexMode::Recent] {
            let dir = std::env::temp_dir().join(format!(
                "bonneville-snapshots-at-{mode:?}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let mut cfg = FlatStateConfig::new(&dir);
            cfg.sync = SyncMode::Never;
            cfg.retention = 8;
            cfg.hash_index = mode;
            let mut st = FlatState::create(cfg).unwrap();

            let k1 = [0x01u8; 32];
            st.apply_ledger(1, &[], &[(k1, Some(vec![1u8; 32]))])
                .unwrap();
            st.apply_ledger(2, &[], &[(k1, Some(vec![2u8; 32]))])
                .unwrap();
            st.apply_ledger(3, &[], &[(k1, Some(vec![3u8; 32]))])
                .unwrap();

            let snaps = st.snapshots_at(&[3, 2, 1, 99]);
            assert_eq!(snaps.len(), 4);
            let s3 = snaps[0].as_ref().expect("seq 3 retained");
            let s2 = snaps[1].as_ref().expect("seq 2 retained");
            let s1 = snaps[2].as_ref().expect("seq 1 retained");
            assert!(snaps[3].is_none());

            // All snapshots in the batch share the exact same Arc<ArenaSnapshot> and SegmentTable.
            assert!(Arc::ptr_eq(&s3.arena, &s2.arena));
            assert!(Arc::ptr_eq(&s2.arena, &s1.arena));
            assert!(Arc::ptr_eq(&s3.segments, &s1.segments));

            // Each snapshot still sees its own historical version of k1.
            assert_eq!(s1.get(&k1).unwrap().as_deref(), Some(&[1u8; 32][..]));
            assert_eq!(s2.get(&k1).unwrap().as_deref(), Some(&[2u8; 32][..]));
            assert_eq!(s3.get(&k1).unwrap().as_deref(), Some(&[3u8; 32][..]));

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn checkpoint_guarded_during_inflight_compaction_and_reseed_isolated() {
        let dir =
            std::env::temp_dir().join(format!("bonneville-h9-inflight-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::Never;
        cfg.retention = 4;
        cfg.checkpoint_every = 1;
        let mut st = FlatState::create(cfg.clone()).unwrap();

        for seq in 1..=6u32 {
            let k = [seq as u8; 32];
            st.apply_ledger(seq, &[], &[(k, Some(vec![seq as u8; 128]))])
                .unwrap();
        }
        assert!(dir.join(CHECKPOINT_FILE).exists());
        assert!(!dir.join(crate::checkpoint::CHECKPOINT_TMP).exists());

        let job = st
            .begin_compaction(crate::CompactOptions {
                force_all: true,
                min_dead_ratio: 0.0,
                ..crate::CompactOptions::default()
            })
            .unwrap()
            .expect("compaction job");
        let output = job.execute().unwrap();
        let pending = st.prepare_compaction_commit(output).unwrap();

        // Direct checkpoint writes are rejected while off-lock compaction commit is in flight.
        assert!(st.checkpoint().is_err());
        assert!(st.checkpoint_with(None, false, None).is_err());

        // Concurrent off-lock checkpoint write + reseed_bulk_load must never clobber temp files.
        let writer = std::thread::spawn(move || {
            pending.write_checkpoint_tmp().unwrap();
            pending
        });

        let reseed_key = [0xAAu8; 32];
        let reseed_val = vec![0x77u8; 96];
        let r_reseed = st
            .reseed_bulk_load(100, &[], std::iter::once((reseed_key, reseed_val.clone())))
            .unwrap();
        assert_eq!(st.latest_seq(), 100);
        assert_eq!(st.root_hash(), r_reseed);

        let pending = writer.join().unwrap();
        assert!(st.finalize_compaction_commit(pending).is_err());

        // Once compaction commit is no longer in flight, checkpoint writes via the
        // operation-scoped state temp file (`checkpoint.state.<gen>.tmp`).
        st.checkpoint().unwrap();
        assert!(dir.join(CHECKPOINT_FILE).exists());
        assert!(!dir
            .join(crate::checkpoint::state_checkpoint_tmp_name(
                st.compaction_generation()
            ))
            .exists());
        drop(st);

        let reopened = FlatState::open(cfg).unwrap();
        assert_eq!(reopened.latest_seq(), 100);
        assert_eq!(reopened.root_hash(), r_reseed);
        assert_eq!(reopened.get(&reseed_key).unwrap(), Some(reseed_val));
        reopened.verify_all().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_latest_ledger_log_rebuild_restores_matching_canonical_header() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville-replace-header-rebuild-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::PerLedger;
        cfg.retention = 4;
        cfg.checkpoint_every = 0;

        let make_header = |seq: u32, account_hash: Hash| -> Vec<u8> {
            let mut h = vec![0u8; 118];
            h[0..4].copy_from_slice(&seq.to_be_bytes());
            h[76..108].copy_from_slice(&account_hash);
            h
        };

        let k1 = [0x01u8; 32];
        let k2 = [0x02u8; 32];
        let mut st = FlatState::create(cfg.clone()).unwrap();

        let c1a = [(k1, Some(vec![0x10; 64])), (k2, Some(vec![0x20; 64]))];
        let r1a = st
            .apply_ledger_with_header(1, &c1a, |root| make_header(1, root))
            .unwrap();

        let c1b = [(k1, Some(vec![0x11; 64]))];
        let r1b = st.preview_root_at(1, &c1b).unwrap().unwrap();
        assert_ne!(r1a, r1b);
        let hdr_1b = make_header(1, r1b);
        assert_eq!(st.replace_latest_ledger(1, &hdr_1b, &c1b).unwrap(), r1b);

        let c2 = [(k2, Some(vec![0x22; 64]))];
        let r2 = st
            .apply_ledger_with_header(2, &c2, |root| make_header(2, root))
            .unwrap();
        let hdr_2 = make_header(2, r2);
        drop(st);

        // Delete checkpoint.bin to force log rebuild + history restoration + auto-checkpoint.
        remove_if_exists(&dir.join(CHECKPOINT_FILE)).unwrap();
        let reopened1 = FlatState::open(cfg.clone()).unwrap();
        assert_eq!(reopened1.header_at(1), Some(hdr_1b.as_slice()));
        assert_eq!(reopened1.header_at(2), Some(hdr_2.as_slice()));
        reopened1.verify_all().unwrap();
        drop(reopened1);

        // Reopen a second time from the auto-written checkpoint: must not fail with RootMismatch.
        let reopened2 = FlatState::open(cfg).unwrap();
        assert_eq!(reopened2.header_at(1), Some(hdr_1b.as_slice()));
        assert_eq!(reopened2.header_at(2), Some(hdr_2.as_slice()));
        reopened2.verify_all().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_latest_ledger_revisit_seq_root_checkpoint_and_compact_open() {
        for run_compact in [false, true] {
            let dir = std::env::temp_dir().join(format!(
                "bonneville-revisit-seq-root-{}-{}",
                run_compact,
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let mut cfg = FlatStateConfig::new(&dir);
            cfg.sync = SyncMode::PerLedger;
            cfg.retention = 8;
            cfg.checkpoint_every = 0;

            let k1 = [0x05u8; 32];
            let mut st = FlatState::create(cfg.clone()).unwrap();

            let r5a = st
                .apply_ledger(5, &[], &[(k1, Some(vec![0x51; 64]))])
                .unwrap();
            let r5b = st
                .replace_latest_ledger(5, &[], &[(k1, Some(vec![0x52; 64]))])
                .unwrap();
            assert_ne!(r5a, r5b);
            let r5a_again = st
                .replace_latest_ledger(5, &[], &[(k1, Some(vec![0x51; 64]))])
                .unwrap();
            assert_eq!(r5a_again, r5a);

            if run_compact {
                st.compact_with(crate::CompactOptions {
                    force_all: true,
                    ..crate::CompactOptions::default()
                })
                .unwrap();
            }
            st.close().unwrap();

            let reopened = FlatState::open(cfg).unwrap();
            assert_eq!(reopened.latest_seq(), 5);
            assert_eq!(reopened.root_hash(), r5a);
            assert_eq!(reopened.recovery_report().replayed_ledgers, 0);
            reopened.verify_all().unwrap();

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn post_checkpoint_empty_change_same_seq_replacement_preserves_new_header() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville-empty-replace-header-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::PerLedger;
        cfg.retention = 4;
        cfg.checkpoint_every = 0;

        let make_header = |seq: u32, account_hash: Hash, close_time: u32| -> Vec<u8> {
            let mut h = vec![0u8; 118];
            h[0..4].copy_from_slice(&seq.to_be_bytes());
            h[76..108].copy_from_slice(&account_hash);
            h[112..116].copy_from_slice(&close_time.to_be_bytes());
            h
        };

        let k1 = [0x09u8; 32];
        let mut st = FlatState::create(cfg.clone()).unwrap();
        let r5 = st
            .apply_ledger_with_header(5, &[(k1, Some(vec![0x91; 64]))], |root| {
                make_header(5, root, 1_000)
            })
            .unwrap();
        let hdr_a = make_header(5, r5, 1_000);
        assert_eq!(st.header_at(5), Some(hdr_a.as_slice()));

        // Checkpoint with hdr_a, then replace seq 5 with identical state (empty changes)
        // and a distinct canonical header hdr_b, and drop without writing a new checkpoint.
        st.checkpoint().unwrap();
        let hdr_b = make_header(5, r5, 2_000);
        assert_ne!(hdr_a, hdr_b);
        assert_eq!(st.replace_latest_ledger(5, &hdr_b, &[]).unwrap(), r5);
        drop(st);

        let reopened = FlatState::open(cfg).unwrap();
        assert_eq!(reopened.latest_seq(), 5);
        assert_eq!(reopened.root_hash(), r5);
        assert_eq!(reopened.header_at(5), Some(hdr_b.as_slice()));
        assert_eq!(reopened.recovery_report().replayed_ledgers, 1);
        reopened.verify_all().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepare_compaction_commit_failure_is_atomic() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville-compact-prepare-atomic-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::PerLedger;
        cfg.segment_bytes = 2048;
        cfg.retention = 2;
        cfg.checkpoint_every = 0;

        let mut st = FlatState::create(cfg.clone()).unwrap();
        let mut keys = Vec::new();
        for i in 0u8..8 {
            let mut k = [0u8; 32];
            k[0] = i;
            keys.push(k);
        }
        for seq in 1u32..=6 {
            let changes: Vec<(Key, Option<Vec<u8>>)> = keys
                .iter()
                .map(|&k| (k, Some(vec![seq as u8; 512])))
                .collect();
            st.apply_ledger(seq, &[], &changes).unwrap();
        }
        st.checkpoint().unwrap();

        let job = st
            .begin_compaction(crate::CompactOptions {
                force_all: true,
                ..crate::CompactOptions::default()
            })
            .unwrap()
            .expect("compaction job");
        let output = job.execute().unwrap();

        // Snapshot live leaf locations, segment IDs, and live_bytes before failure.
        let mut locs_before = Vec::new();
        st.arena
            .for_each_leaf(|l| locs_before.push((l, st.arena.leaf_loc(l))));
        let segs_before: Vec<(u32, u64)> = st.log.iter().map(|s| (s.id, s.live_bytes)).collect();

        // Temporarily corrupt journal.log so journal.read_all() fails in prepare_compaction_commit.
        let jpath = dir.join(JOURNAL_FILE);
        let orig_journal = std::fs::read(&jpath).unwrap();
        let mut corrupt_journal = orig_journal.clone();
        let last = corrupt_journal.len() - 1;
        corrupt_journal[last] ^= 0xFF;
        std::fs::write(&jpath, &corrupt_journal).unwrap();

        let err = st.prepare_compaction_commit(output);
        assert!(err.is_err(), "expected prepare_compaction_commit to fail");

        // Restore journal.log and verify in-memory log + arena state is completely untouched.
        std::fs::write(&jpath, &orig_journal).unwrap();
        let mut locs_after = Vec::new();
        st.arena
            .for_each_leaf(|l| locs_after.push((l, st.arena.leaf_loc(l))));
        let segs_after: Vec<(u32, u64)> = st.log.iter().map(|s| (s.id, s.live_bytes)).collect();
        assert_eq!(locs_before, locs_after);
        assert_eq!(segs_before, segs_after);

        // Subsequent commit and reopen from checkpoint + journal replay must succeed cleanly.
        let r7 = st
            .apply_ledger(7, &[], &[(keys[0], Some(vec![7u8; 512]))])
            .unwrap();
        drop(st);

        let reopened = FlatState::open(cfg).unwrap();
        assert_eq!(reopened.latest_seq(), 7);
        assert_eq!(reopened.root_hash(), r7);
        reopened.verify_all().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn checkpoint_rejects_inner_cycle_and_duplicate_garbage_and_falls_back_to_log() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville-ckpt-validate-tree-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::PerLedger;
        cfg.retention = 4;
        cfg.checkpoint_every = 0;

        // Two keys sharing nibble 0 (0x10.. and 0x11..) force a depth-1 inner node under root.
        let mut k1 = [0u8; 32];
        k1[0] = 0x10;
        let mut k2 = [0u8; 32];
        k2[0] = 0x11;

        let mut st = FlatState::create(cfg.clone()).unwrap();
        st.apply_ledger(
            1,
            &[],
            &[(k1, Some(vec![0xA1; 32])), (k2, Some(vec![0xA2; 32]))],
        )
        .unwrap();
        let r2 = st
            .apply_ledger(2, &[], &[(k1, Some(vec![0xB1; 32]))])
            .unwrap();

        // Case 1: duplicate index in garbage_leaf -> checkpoint must be rejected and rebuilt from log.
        {
            let mut bad_garbage = st.versions.back().unwrap().garbage_leaf.clone();
            assert!(!bad_garbage.is_empty());
            bad_garbage.push(bad_garbage[0]);
            let saved = std::mem::replace(
                &mut st.versions.back_mut().unwrap().garbage_leaf,
                bad_garbage,
            );
            st.arena.materialize_free_lists();
            let meta = crate::checkpoint::encode_meta(&st, None);
            let snap = st.arena.snapshot();
            crate::checkpoint::write_tmp_from_snapshot(&dir, &meta, &snap, true).unwrap();
            std::fs::rename(
                dir.join(crate::checkpoint::CHECKPOINT_TMP),
                dir.join(CHECKPOINT_FILE),
            )
            .unwrap();
            st.versions.back_mut().unwrap().garbage_leaf = saved;
        }
        drop(st);

        let mut reopened = FlatState::open(cfg.clone()).unwrap();
        assert!(
            reopened.recovery_report().rebuilt_from_log,
            "duplicate garbage_leaf checkpoint should fall back to log rebuild"
        );
        assert_eq!(reopened.latest_seq(), 2);
        assert_eq!(reopened.root_hash(), r2);
        reopened.verify_all().unwrap();

        // Case 2: depth-1 inner node pointing to itself beneath a valid root hash.
        {
            let root = reopened.versions.back().unwrap().root;
            let child = match reopened.arena.inner(root).branch(1) {
                Slot::Inner(n) => n,
                other => panic!("expected depth-1 inner node at nibble 1, got {other:?}"),
            };
            // Mutate `child` in-place to have child slot 0 be an inner pointer back to `child`
            // (preserving `root`'s own stored hash so 1-level root check alone would not catch it).
            let class = (child >> 28) as usize;
            let idx = child & ((1u32 << 28) - 1);
            let slot = reopened.arena.inner[class].slot_mut(idx);
            // Layout: hash[0..32], mask[32..34], leaf_mask[34..36], children[36..]
            let mask = u16::from_le_bytes(slot[32..34].try_into().unwrap());
            let first_bit = 1u16 << mask.trailing_zeros();
            let leaf_mask = u16::from_le_bytes(slot[34..36].try_into().unwrap()) & !first_bit;
            slot[34..36].copy_from_slice(&leaf_mask.to_le_bytes());
            slot[36..40].copy_from_slice(&child.to_le_bytes());

            reopened.arena.materialize_free_lists();
            let meta = crate::checkpoint::encode_meta(&reopened, None);
            let snap = reopened.arena.snapshot();
            crate::checkpoint::write_tmp_from_snapshot(&dir, &meta, &snap, true).unwrap();
            std::fs::rename(
                dir.join(crate::checkpoint::CHECKPOINT_TMP),
                dir.join(CHECKPOINT_FILE),
            )
            .unwrap();
        }
        drop(reopened);

        let reopened2 = FlatState::open(cfg).unwrap();
        assert!(
            reopened2.recovery_report().rebuilt_from_log,
            "cyclic inner-node checkpoint should fall back to log rebuild"
        );
        assert_eq!(reopened2.latest_seq(), 2);
        assert_eq!(reopened2.root_hash(), r2);
        reopened2.verify_all().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn close_and_compaction_preserve_same_seq_replace_latest_ledger() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville-close-replace-same-seq-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::PerLedger;
        cfg.segment_bytes = 2048;
        cfg.retention = 8;
        cfg.checkpoint_every = 0;

        let make_header = |seq: u32, account_hash: Hash, close_time: u32| -> Vec<u8> {
            let mut h = vec![0u8; 118];
            h[0..4].copy_from_slice(&seq.to_be_bytes());
            h[76..108].copy_from_slice(&account_hash);
            h[112..116].copy_from_slice(&close_time.to_be_bytes());
            h
        };

        let k1 = [0x21u8; 32];
        let mut st = FlatState::create(cfg.clone()).unwrap();
        let r5a = st
            .apply_ledger_with_header(5, &[(k1, Some(vec![0x51; 64]))], |root| {
                make_header(5, root, 1_000)
            })
            .unwrap();
        st.checkpoint().unwrap();

        // Replace seq 5 after checkpoint at seq 5, then close() must write a fresh checkpoint.
        let r5b = st
            .replace_latest_ledger(5, &[], &[(k1, Some(vec![0x52; 64]))])
            .unwrap();
        assert_ne!(r5a, r5b);
        let hdr_b = make_header(5, r5b, 2_000);
        assert_eq!(st.replace_latest_ledger(5, &hdr_b, &[]).unwrap(), r5b);
        st.close().unwrap();

        let mut reopened = FlatState::open(cfg.clone()).unwrap();
        assert_eq!(reopened.recovery_report().replayed_ledgers, 0);
        assert_eq!(reopened.latest_seq(), 5);
        assert_eq!(reopened.root_hash(), r5b);
        assert_eq!(reopened.header_at(5), Some(hdr_b.as_slice()));
        reopened.verify_all().unwrap();

        // Also test same-seq replacement during Phase 2 of background compaction:
        // finalize_compaction_commit must preserve since_checkpoint >= 1 and close() must checkpoint.
        for i in 0u8..8 {
            let mut k = [0u8; 32];
            k[0] = i + 10;
            reopened
                .apply_ledger(6 + u32::from(i), &[], &[(k, Some(vec![i; 512]))])
                .unwrap();
        }
        let tip_seq = reopened.latest_seq();
        let job = reopened
            .begin_compaction(crate::CompactOptions {
                force_all: true,
                ..crate::CompactOptions::default()
            })
            .unwrap()
            .expect("compaction job");
        let output = job.execute().unwrap();
        let pending = reopened.prepare_compaction_commit(output).unwrap();
        pending.write_checkpoint_tmp().unwrap();

        let r_rep = reopened
            .replace_latest_ledger(tip_seq, &[], &[(k1, Some(vec![0x77; 64]))])
            .unwrap();
        reopened.finalize_compaction_commit(pending).unwrap();
        assert!(
            reopened.since_checkpoint >= 1,
            "same-seq replacement during Phase 2 must keep since_checkpoint >= 1"
        );
        reopened.close().unwrap();

        let reopened2 = FlatState::open(cfg).unwrap();
        assert_eq!(reopened2.recovery_report().replayed_ledgers, 0);
        assert_eq!(reopened2.latest_seq(), tip_seq);
        assert_eq!(reopened2.root_hash(), r_rep);
        reopened2.verify_all().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_and_reset_empty_remove_orphaned_state_checkpoint_tmps() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville-orphan-state-ckpt-tmp-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::PerLedger;

        let k1 = [0x33u8; 32];
        let mut st = FlatState::create(cfg.clone()).unwrap();
        st.apply_ledger(1, &[], &[(k1, Some(vec![0x11; 32]))])
            .unwrap();
        st.close().unwrap();

        let tmp0 = dir.join(crate::checkpoint::state_checkpoint_tmp_name(0));
        let tmp7 = dir.join(crate::checkpoint::state_checkpoint_tmp_name(7));
        std::fs::write(&tmp0, b"orphan-0").unwrap();
        std::fs::write(&tmp7, b"orphan-7").unwrap();
        assert!(tmp0.exists() && tmp7.exists());

        let mut reopened = FlatState::open(cfg).unwrap();
        assert!(!tmp0.exists(), "open() must remove checkpoint.state.0.tmp");
        assert!(!tmp7.exists(), "open() must remove checkpoint.state.7.tmp");

        let tmp9 = dir.join(crate::checkpoint::state_checkpoint_tmp_name(9));
        std::fs::write(&tmp0, b"orphan-0b").unwrap();
        std::fs::write(&tmp9, b"orphan-9").unwrap();
        reopened
            .reseed_bulk_load(2, &[], std::iter::once((k1, vec![0x22; 32])))
            .unwrap();
        assert!(
            !tmp0.exists(),
            "reset_empty() must remove checkpoint.state.0.tmp"
        );
        assert!(
            !tmp9.exists(),
            "reset_empty() must remove checkpoint.state.9.tmp"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_lookup_handle_latest_snapshot_populated_under_hash_index_off() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville-lookup-snap-hash-off-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::PerLedger;
        cfg.hash_index = HashIndexMode::Off;

        let k1 = [0x44u8; 32];
        let v1 = vec![0xAB; 48];
        let mut st = FlatState::create(cfg.clone()).unwrap();
        let handle = st.node_lookup_handle();
        assert!(handle.latest_snapshot().is_none());

        let r1 = st.apply_ledger(1, &[], &[(k1, Some(v1.clone()))]).unwrap();
        let snap = handle
            .latest_snapshot()
            .expect("latest_snapshot must be Some under HashIndexMode::Off");
        assert_eq!(snap.seq(), 1);
        assert_eq!(snap.root_hash(), r1);
        assert_eq!(snap.get(&k1).unwrap(), Some(v1.clone()));
        assert_eq!(handle.node_by_hash(&r1).unwrap(), None);
        st.close().unwrap();

        let reopened = FlatState::open(cfg).unwrap();
        let snap2 = reopened
            .node_lookup_handle()
            .latest_snapshot()
            .expect("latest_snapshot must be populated after open() under HashIndexMode::Off");
        assert_eq!(snap2.seq(), 1);
        assert_eq!(snap2.get(&k1).unwrap(), Some(v1));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_by_id_rejects_leaf_pointing_at_tombstone() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville-node-by-id-tombstone-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = SyncMode::PerLedger;

        let mut k1 = [0u8; 32];
        k1[0] = 0x10;
        let mut k2 = [0u8; 32];
        k2[0] = 0x20;

        let mut st = FlatState::create(cfg).unwrap();
        st.apply_ledger(
            1,
            &[],
            &[(k1, Some(vec![0x11; 32])), (k2, Some(vec![0x22; 32]))],
        )
        .unwrap();
        let pos_before_delete = st.log_position();
        st.apply_ledger(2, &[], &[(k2, None)]).unwrap();

        // The tombstone for k2 was written right at pos_before_delete.
        let tomb_loc = Loc::new(pos_before_delete.0, pos_before_delete.1, padded_len(0));
        assert!(st.log.read(tomb_loc).unwrap().is_tombstone());

        let root = st.current_root();
        let leaf = st.arena.find_leaf(root, &k1).expect("k1 leaf");
        st.arena.set_leaf_loc(leaf, tomb_loc);

        let id = NodeId::new(1, &k1);
        let res = st.node_by_id(2, &id);
        assert!(
            matches!(res, Err(FlatStateError::Corrupt(_))),
            "expected Corrupt when leaf points at tombstone, got {res:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_to_seq_rewinds_multi_ledger_fork_and_recovers_cleanly() {
        let dir =
            std::env::temp_dir().join(format!("bonneville_rollback_multi_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let mut cfg = FlatStateConfig::new(&dir);
        cfg.retention = 32;
        cfg.hash_index = HashIndexMode::Recent;
        cfg.checkpoint_every = 0;

        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let k3 = [0x33u8; 32];
        let k_dead = [0x44u8; 32];
        let k_win = [0x55u8; 32];

        let mut st = FlatState::create(cfg.clone()).unwrap();
        st.apply_ledger(
            1,
            &[],
            &[
                (k1, Some(vec![0xA1; 32])),
                (k2, Some(vec![0xA2; 32])),
                (k3, Some(vec![0xA3; 32])),
            ],
        )
        .unwrap();
        for seq in 2..=5u32 {
            st.apply_ledger(seq, &[], &[(k1, Some(vec![seq as u8; 32]))])
                .unwrap();
        }
        let root_5 = st.root_hash();

        // Commit 5 speculative dead-fork ledgers (6..=10) including a stale checkpoint at seq 8.
        for seq in 6..=10u32 {
            let changes = match seq {
                6 => vec![(k2, Some(vec![0xDE; 32])), (k_dead, Some(vec![0xAD; 32]))],
                7 => vec![(k3, None)],
                _ => vec![(k_dead, Some(vec![seq as u8; 32]))],
            };
            st.apply_ledger(seq, &[], &changes).unwrap();
            if seq == 8 {
                st.checkpoint().unwrap();
            }
        }
        assert_eq!(st.latest_seq(), 10);
        assert!(st.get(&k_dead).unwrap().is_some());
        assert!(st.get(&k3).unwrap().is_none());

        // Reject wrong root and invalid target seq.
        assert!(st.rollback_to_seq(5, [0xFF; 32]).is_err());
        assert!(st.rollback_to_seq(11, root_5).is_err());

        // Roll back 5 speculative ledgers to seq 5.
        let rolled = st.rollback_to_seq(5, root_5).unwrap();
        assert_eq!(rolled, 5);
        assert_eq!(st.latest_seq(), 5);
        assert_eq!(st.root_hash(), root_5);
        assert_eq!(st.get(&k2).unwrap().as_deref(), Some(&[0xA2u8; 32][..]));
        assert_eq!(st.get(&k3).unwrap().as_deref(), Some(&[0xA3u8; 32][..]));
        assert!(st.get(&k_dead).unwrap().is_none());

        // Idempotent no-op when already at target.
        assert_eq!(st.rollback_to_seq(5, root_5).unwrap(), 0);

        // Apply canonical winning branch 6..=8.
        st.apply_ledger(6, &[], &[(k_win, Some(vec![0x77; 32]))])
            .unwrap();
        st.apply_ledger(7, &[], &[(k1, Some(vec![0x78; 32]))])
            .unwrap();
        let root_8 = st
            .apply_ledger(8, &[], &[(k_win, Some(vec![0x79; 32]))])
            .unwrap();
        drop(st);

        // Reopen from disk (full log rebuild after checkpoint removal) and verify exact state.
        let reopened = FlatState::open(cfg).unwrap();
        assert_eq!(reopened.latest_seq(), 8);
        assert_eq!(reopened.root_hash(), root_8);
        assert_eq!(
            reopened.get(&k_win).unwrap().as_deref(),
            Some(&[0x79u8; 32][..])
        );
        assert_eq!(
            reopened.get(&k2).unwrap().as_deref(),
            Some(&[0xA2u8; 32][..])
        );
        assert_eq!(
            reopened.get(&k3).unwrap().as_deref(),
            Some(&[0xA3u8; 32][..])
        );
        assert!(reopened.get(&k_dead).unwrap().is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_preserves_immutable_snapshots_and_handles_all_index_modes() {
        for mode in [
            HashIndexMode::Off,
            HashIndexMode::Recent,
            HashIndexMode::Full,
        ] {
            let dir = std::env::temp_dir().join(format!(
                "bonneville_rollback_snap_{mode:?}_{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);

            let mut cfg = FlatStateConfig::new(&dir);
            cfg.retention = 32;
            cfg.hash_index = mode;
            cfg.checkpoint_every = 100;

            let k1 = [0x11u8; 32];
            let k2 = [0x22u8; 32];
            let mut st = FlatState::create(cfg.clone()).unwrap();
            st.apply_ledger(1, &[], &[(k1, Some(vec![0x10; 48]))])
                .unwrap();
            let root_2 = st
                .apply_ledger(2, &[], &[(k2, Some(vec![0x20; 48]))])
                .unwrap();

            // Speculative fork 3..=4
            st.apply_ledger(3, &[], &[(k1, Some(vec![0xD3; 48]))])
                .unwrap();
            st.apply_ledger(4, &[], &[(k2, Some(vec![0xD4; 48]))])
                .unwrap();
            let fork_snap = st.snapshot().expect("fork snapshot");
            let gen_before = st.compaction_generation();

            // Capture stale leaf hash from dead fork to verify hash-index cleanup.
            let dead_leaf_hash = {
                let l = st.arena.find_leaf(st.current_root(), &k2).unwrap();
                st.arena.leaf_hash(l)
            };

            // Rollback to seq 2 and apply a winning branch that overwrites the same keys.
            assert_eq!(st.rollback_to_seq(2, root_2).unwrap(), 2);
            assert_ne!(st.compaction_generation(), gen_before);
            if mode != HashIndexMode::Off {
                assert!(st.node_by_hash(&dead_leaf_hash).unwrap().is_none());
            }
            st.apply_ledger(
                3,
                &[],
                &[(k1, Some(vec![0x99; 48])), (k2, Some(vec![0x88; 48]))],
            )
            .unwrap();

            // Old snapshot MUST still read the exact dead-fork values without EOF or corruption!
            assert_eq!(
                fork_snap.get(&k1).unwrap().as_deref(),
                Some(&[0xD3u8; 48][..])
            );
            assert_eq!(
                fork_snap.get(&k2).unwrap().as_deref(),
                Some(&[0xD4u8; 48][..])
            );
            // New tip reads the winning branch values.
            assert_eq!(st.get(&k1).unwrap().as_deref(), Some(&[0x99u8; 48][..]));
            assert_eq!(st.get(&k2).unwrap().as_deref(), Some(&[0x88u8; 48][..]));
            st.verify_all().unwrap();

            drop(fork_snap);
            drop(st);
            let reopened = FlatState::open(cfg).unwrap();
            reopened.verify_all().unwrap();
            assert_eq!(
                reopened.get(&k1).unwrap().as_deref(),
                Some(&[0x99u8; 48][..])
            );
            assert_eq!(
                reopened.get(&k2).unwrap().as_deref(),
                Some(&[0x88u8; 48][..])
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn rollback_to_empty_ledger_after_full_log_recovery_preserves_segments() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville_rollback_empty_recovered_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let mut cfg = FlatStateConfig::new(&dir);
        cfg.retention = 32;
        cfg.hash_index = HashIndexMode::Full;
        cfg.checkpoint_every = 0;

        let k1 = [0x31u8; 32];
        let k2 = [0x32u8; 32];
        {
            let mut st = FlatState::create(cfg.clone()).unwrap();
            st.apply_ledger(1, &[], &[(k1, Some(vec![0xAA; 64]))])
                .unwrap();
            st.apply_ledger(2, &[], &[(k2, Some(vec![0xBB; 64]))])
                .unwrap();
        }
        // Reopen via full-log recovery (leaves `log.active == 0` until next write).
        let mut st = FlatState::open(cfg.clone()).unwrap();
        // Empty ledger 3 records `(0, 0)` when `active == 0`!
        let root_3 = st.apply_ledger(3, &[], &[]).unwrap();
        // Speculative fork on ledgers 4..=5
        st.apply_ledger(4, &[], &[(k1, Some(vec![0xDD; 64]))])
            .unwrap();
        st.apply_ledger(5, &[], &[(k2, None)]).unwrap();

        // Rollback to empty ledger 3 must NOT delete segments holding seq 1..=2!
        assert_eq!(st.rollback_to_seq(3, root_3).unwrap(), 2);
        assert_eq!(st.latest_seq(), 3);
        assert_eq!(st.root_hash(), root_3);
        assert_eq!(st.get(&k1).unwrap().as_deref(), Some(&[0xAAu8; 64][..]));
        assert_eq!(st.get(&k2).unwrap().as_deref(), Some(&[0xBBu8; 64][..]));
        st.verify_all().unwrap();

        // Pending compaction relocation state must block rollback.
        st.apply_ledger(4, &[], &[(k1, Some(vec![0xEE; 64]))])
            .unwrap();
        st.pending_ranges_stale = true;
        assert!(st.rollback_to_seq(3, root_3).is_err());
        st.pending_ranges_stale = false;

        drop(st);
        let reopened = FlatState::open(cfg).unwrap();
        reopened.verify_all().unwrap();
        assert_eq!(reopened.latest_seq(), 4);
        assert_eq!(
            reopened.get(&k1).unwrap().as_deref(),
            Some(&[0xEEu8; 64][..])
        );
        assert_eq!(
            reopened.get(&k2).unwrap().as_deref(),
            Some(&[0xBBu8; 64][..])
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_and_replace_ledger_switches_lower_seq_fork_and_rejects_bad_root() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville_rollback_replace_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let mut cfg = FlatStateConfig::new(&dir);
        cfg.retention = 32;
        cfg.hash_index = HashIndexMode::Full;
        cfg.checkpoint_every = 0;

        let mut st = FlatState::create(cfg.clone()).unwrap();
        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let k3 = [0x33u8; 32];
        let k4 = [0x44u8; 32];
        let k5 = [0x55u8; 32];

        st.apply_ledger(
            1,
            &[],
            &[(k1, Some(vec![0x01; 48])), (k2, Some(vec![0x02; 48]))],
        )
        .unwrap();
        st.apply_ledger(2, &[], &[(k3, Some(vec![0x03; 48]))])
            .unwrap();
        // Speculative branch: 3 -> 4 -> 5
        st.apply_ledger(
            3,
            &[],
            &[(k1, Some(vec![0x31; 48])), (k4, Some(vec![0x34; 48]))],
        )
        .unwrap();
        st.apply_ledger(
            4,
            &[],
            &[(k2, Some(vec![0x42; 48])), (k5, Some(vec![0x45; 48]))],
        )
        .unwrap();
        let root_5 = st
            .apply_ledger(5, &[], &[(k3, None), (k4, Some(vec![0x54; 48]))])
            .unwrap();

        // Build target alternate ledger 3_alt in a SHAMap:
        // - k1 = 0x91 (differs from both 3_old and 5)
        // - k2 = 0x42 (equals 5, differs from 3_old!)
        // - k3 = absent (equals 5, differs from 3_old!)
        // - k4 = absent (differs from 5)
        // - k5 = 0x45 (equals 5, absent in 3_old!)
        let mut alt = xrpl_shamap::SHAMap::new(xrpl_shamap::SHAMapKind::State);
        alt.insert(k1, vec![0x91; 48]).unwrap();
        alt.insert(k2, vec![0x42; 48]).unwrap();
        alt.insert(k5, vec![0x45; 48]).unwrap();
        alt.set_immutable();
        let alt_root = alt.root_hash();

        // Compute delta from current tip (seq 5) to alt (seq 3_alt), just like commit_flat_locked.
        let changes_from_5 = st.diff_to_shamap(&alt).unwrap();

        // Construct a 118-byte raw XRPL header with seq=3 and WRONG account_hash first.
        let mut bad_hdr = vec![0u8; 118];
        bad_hdr[0..4].copy_from_slice(&3u32.to_be_bytes());
        bad_hdr[76..108].copy_from_slice(&[0xFFu8; 32]);
        assert!(st
            .rollback_and_replace_ledger(3, &bad_hdr, &changes_from_5)
            .is_err());
        // Must NOT have rolled back on root mismatch!
        assert_eq!(st.latest_seq(), 5);
        assert_eq!(st.root_hash(), root_5);

        // Now pass the valid header for 3_alt.
        let mut good_hdr = vec![0u8; 118];
        good_hdr[0..4].copy_from_slice(&3u32.to_be_bytes());
        good_hdr[76..108].copy_from_slice(&alt_root);
        let installed_root = st
            .rollback_and_replace_ledger(3, &good_hdr, &changes_from_5)
            .unwrap();
        assert_eq!(installed_root, alt_root);
        assert_eq!(st.latest_seq(), 3);
        assert_eq!(st.root_hash(), alt_root);
        assert_eq!(st.get(&k1).unwrap().as_deref(), Some(&[0x91u8; 48][..]));
        assert_eq!(st.get(&k2).unwrap().as_deref(), Some(&[0x42u8; 48][..]));
        assert_eq!(st.get(&k3).unwrap(), None);
        assert_eq!(st.get(&k4).unwrap(), None);
        assert_eq!(st.get(&k5).unwrap().as_deref(), Some(&[0x45u8; 48][..]));
        st.verify_all().unwrap();

        drop(st);
        let reopened = FlatState::open(cfg).unwrap();
        reopened.verify_all().unwrap();
        assert_eq!(reopened.latest_seq(), 3);
        assert_eq!(reopened.root_hash(), alt_root);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_to_seq_preserves_compacted_output_segments_when_active_kept() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville_rollback_after_compact_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let mut cfg = FlatStateConfig::new(&dir);
        cfg.retention = 4;
        cfg.segment_bytes = 4096;
        cfg.checkpoint_every = 0;

        let k_keep = [0x11u8; 32];
        let k_churn = [0x22u8; 32];
        let k_active = [0x33u8; 32];
        let k_fork = [0x44u8; 32];
        let k_win = [0x55u8; 32];

        let mut st = FlatState::create(cfg.clone()).unwrap();
        // Fill segment 1 with live + soon-to-be-dead records and roll onto segment 2.
        st.apply_ledger(
            1,
            &[],
            &[
                (k_keep, Some(vec![0xA1; 512])),
                (k_churn, Some(vec![0xB1; 1500])),
            ],
        )
        .unwrap();
        st.apply_ledger(2, &[], &[(k_churn, Some(vec![0xB2; 1500]))])
            .unwrap();
        st.apply_ledger(3, &[], &[(k_active, Some(vec![0xC1; 1500]))])
            .unwrap();
        // Advance past retention=4 so ledgers 1..=2 are evicted and their `k_churn`
        // records in segment 1 become dead while segment 2 remains active.
        st.apply_ledger(4, &[], &[(k_churn, Some(vec![0xB3; 256]))])
            .unwrap();
        st.apply_ledger(5, &[], &[(k_churn, Some(vec![0xB4; 256]))])
            .unwrap();
        st.apply_ledger(6, &[], &[(k_active, Some(vec![0xC2; 256]))])
            .unwrap();
        let active_seg = st.log.active;
        assert!(active_seg > 1, "expected rollover onto a second segment");

        // Compact only sealed segment(s), keeping the lower-ID active segment open and
        // attaching a higher-ID compacted output segment.
        let stats = st
            .compact_with(crate::CompactOptions {
                min_dead_ratio: 0.1,
                force_all: false,
                min_reclaim_bytes: 0,
                include_active_segment: false,
            })
            .unwrap();
        assert!(stats.segments_compacted >= 1);
        assert_eq!(st.log.active, active_seg);
        let compacted_seg = *st
            .log
            .ids()
            .iter()
            .find(|&&id| id > active_seg)
            .expect("compaction should attach a higher-ID output segment");

        // Target ledger appended onto the lower-ID active segment.
        let root_7 = st
            .apply_ledger(7, &[], &[(k_active, Some(vec![0xC3; 512]))])
            .unwrap();

        // Dead fork appends to `active_seg` and rolls into a new segment above `compacted_seg`.
        st.apply_ledger(8, &[], &[(k_fork, Some(vec![0xD1; 512]))])
            .unwrap();
        assert_eq!(st.log.active, active_seg);
        st.apply_ledger(9, &[], &[(k_fork, Some(vec![0xD2; 2500]))])
            .unwrap();
        let fork_seg = st.log.active;
        assert!(fork_seg > compacted_seg);

        // Roll back to seq 7: compacted output segment must survive, fork segment unlinked,
        // and `log.active` restored to `active_seg`.
        assert_eq!(st.rollback_to_seq(7, root_7).unwrap(), 2);
        assert_eq!(st.latest_seq(), 7);
        assert_eq!(st.root_hash(), root_7);
        assert!(st.log.seg(compacted_seg).is_some());
        assert!(st.log.seg(fork_seg).is_none());
        assert_eq!(st.log.active, active_seg);
        assert_eq!(
            st.get(&k_keep).unwrap().as_deref(),
            Some(&[0xA1u8; 512][..])
        );
        assert_eq!(
            st.get(&k_churn).unwrap().as_deref(),
            Some(&[0xB4u8; 256][..])
        );
        assert_eq!(
            st.get(&k_active).unwrap().as_deref(),
            Some(&[0xC3u8; 512][..])
        );
        assert!(st.get(&k_fork).unwrap().is_none());
        st.verify_all().unwrap();

        // Subsequent writes and full reopen must succeed cleanly.
        let root_8 = st
            .apply_ledger(8, &[], &[(k_win, Some(vec![0xE1; 512]))])
            .unwrap();
        drop(st);

        let reopened = FlatState::open(cfg).unwrap();
        assert_eq!(reopened.latest_seq(), 8);
        assert_eq!(reopened.root_hash(), root_8);
        assert_eq!(
            reopened.get(&k_keep).unwrap().as_deref(),
            Some(&[0xA1u8; 512][..])
        );
        assert_eq!(
            reopened.get(&k_win).unwrap().as_deref(),
            Some(&[0xE1u8; 512][..])
        );
        reopened.verify_all().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_after_compaction_preserves_relocated_leaves_and_recovers() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville-rollback-after-compaction-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.segment_bytes = 6144;
        cfg.retention = 16;
        cfg.checkpoint_every = 100;
        cfg.sync = SyncMode::PerLedger;

        let mut st = FlatState::create(cfg.clone()).unwrap();

        // Populate enough keys/overwrites across multiple small segments so sealed segments
        // exist alongside an active segment that still has room (`include_active_segment: false`).
        let keys: Vec<[u8; 32]> = (1u8..=24)
            .map(|b| {
                let mut k = [0u8; 32];
                k[0] = b;
                k
            })
            .collect();
        for seq in 1u32..=10 {
            let changes: Vec<([u8; 32], Option<Vec<u8>>)> = keys
                .iter()
                .enumerate()
                .map(|(i, &k)| (k, Some(vec![(seq as u8).wrapping_add(i as u8); 128])))
                .collect();
            st.apply_ledger(seq, &[], &changes).unwrap();
        }
        let seq_10_root = st.root_hash();
        let active_before = st.log.active;
        assert!(active_before > 1);

        // Run production-style compaction (`include_active_segment: false`): older sealed
        // segments are compacted into a higher-numbered segment (> active_before) while
        // active_before remains the active append segment!
        let job = st
            .begin_compaction(crate::CompactOptions {
                force_all: false,
                min_dead_ratio: 0.0,
                min_reclaim_bytes: 0,
                include_active_segment: false,
                ..crate::CompactOptions::default()
            })
            .unwrap()
            .expect("compaction job should be prepared across sealed segments");
        let output = job.execute().unwrap();
        let pending = st.prepare_compaction_commit(output).unwrap();
        pending.write_checkpoint_tmp().unwrap();
        let stats = st.finalize_compaction_commit(pending).unwrap();
        assert!(stats.records_moved > 0);
        assert_eq!(st.log.active, active_before);

        // Confirm at least one surviving leaf now sits in a compacted segment > active_before.
        let mut max_leaf_seg = 0u32;
        st.arena
            .for_each_leaf(|l| max_leaf_seg = max_leaf_seg.max(st.arena.leaf_loc(l).seg()));
        assert!(
            max_leaf_seg > active_before,
            "expected compacted leaves in seg > active ({active_before}), got max_leaf_seg={max_leaf_seg}"
        );

        // Apply two speculative ledgers (11 with an overwrite, 12 with a deletion) into active_before.
        st.apply_ledger(11, &[], &[(keys[0], Some(vec![0xE1; 128]))])
            .unwrap();
        st.apply_ledger(12, &[], &[(keys[1], None)]).unwrap();
        assert_eq!(
            st.log.active, active_before,
            "ledgers 11-12 must stay in active_before so cut_seg < max_leaf_seg"
        );

        // Roll back to seq 10 — previously failed with "surviving leaf loc ... falls inside
        // rollback cut" because compacted leaves lived in seg > cut_seg (active_before).
        let rolled = st.rollback_to_seq(10, seq_10_root).unwrap();
        assert_eq!(rolled, 2);
        assert_eq!(st.latest_seq(), 10);
        assert_eq!(st.root_hash(), seq_10_root);
        assert!(st.get(&keys[1]).unwrap().is_some());
        st.verify_all().unwrap();

        // Apply an alternate seq 11' and simulate a CRASH (drop WITHOUT close()) so reopen
        // must replay seq 11' from the checkpoint at seq 10!
        let alt_11_root = st
            .apply_ledger(11, &[], &[(keys[0], Some(vec![0xF1; 128]))])
            .unwrap();
        assert_eq!(
            st.get(&keys[0]).unwrap().as_deref(),
            Some(&[0xF1u8; 128][..])
        );
        st.verify_all().unwrap();
        drop(st);

        let mut reopened = FlatState::open(cfg.clone()).unwrap();
        assert_eq!(reopened.recovery_report().replayed_ledgers, 1);
        reopened.verify_all().unwrap();
        assert_eq!(reopened.latest_seq(), 11);
        assert_eq!(reopened.root_hash(), alt_11_root);
        assert_eq!(
            reopened.get(&keys[0]).unwrap().as_deref(),
            Some(&[0xF1u8; 128][..])
        );
        assert!(reopened.get(&keys[1]).unwrap().is_some());

        // Advance past seq 12 and verify full log-rebuild recovery when checkpoint is missing.
        reopened
            .apply_ledger(12, &[], &[(keys[2], Some(vec![0xF2; 128]))])
            .unwrap();
        let final_root = reopened
            .apply_ledger(13, &[], &[(keys[3], Some(vec![0xF3; 128]))])
            .unwrap();
        reopened.close().unwrap();
        let _ = std::fs::remove_file(dir.join(CHECKPOINT_FILE));
        let rebuilt = FlatState::open(cfg).unwrap();
        assert!(rebuilt.recovery_report().rebuilt_from_log);
        rebuilt.verify_all().unwrap();
        assert_eq!(rebuilt.latest_seq(), 13);
        assert_eq!(rebuilt.root_hash(), final_root);
        assert!(rebuilt.get(&keys[1]).unwrap().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_and_reset_empty_remove_orphaned_rollback_tmps() {
        let dir = std::env::temp_dir().join(format!(
            "bonneville_rollback_tmp_cleanup_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let cfg = FlatStateConfig::new(&dir);
        let orphan = dir.join("objects-000001.log.rollback.tmp");
        {
            let mut st = FlatState::create(cfg.clone()).unwrap();
            st.apply_ledger(1, &[], &[([0x11u8; 32], Some(vec![0xAA; 32]))])
                .unwrap();
        }

        std::fs::write(&orphan, b"stale rollback temp").unwrap();
        assert!(orphan.exists());
        let mut st = FlatState::open(cfg).unwrap();
        assert!(!orphan.exists(), "open must remove orphaned rollback.tmp");

        std::fs::write(&orphan, b"stale rollback temp").unwrap();
        assert!(orphan.exists());
        st.reset_empty().unwrap();
        assert!(
            !orphan.exists(),
            "reset_empty must remove orphaned rollback.tmp"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
