//! Deterministic Genesis Ledger 1, `FileNodeStore` persistence, `LedgerManager`,
//! and `LedgerExecutor` / `ConsensusAdaptor` backed by `xrpl-tx-engine`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[cfg(test)]
use xrpl_bonneville::{CompactOptions, CompactStats, CompactionJob, CompactionOutput};
use xrpl_bonneville::{
    FlatState, FlatStateConfig, FlatStateError, HashIndexMode, NodeId, NodeLookupHandle,
    StateSnapshot,
};
use xrpl_codec::{sf, LedgerEntryType, STObject, TransactionType, K_MAX_NATIVE_N};
use xrpl_consensus::{
    CloseLedgerRequest, CloseLedgerResult, ConsensusAdaptor, ConsensusError, LedgerExecutor,
    OrderedTx, TxSet,
};
use xrpl_crypto::{AccountId, Hash256, KeyType, Seed};
use xrpl_nodestore::{
    load_ledger_header_and_tx_map, load_shamap_leaf, load_shamap_with_base, save_ledger,
    save_ledger_header_and_tx_map, save_ledger_with_base, LedgerSnapshot, MemoryNodeStore,
    NodeObjectType, NodeStore,
};
use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind, SHAMapNodeCache, LCF_NO_CONSENSUS_TIME};
use xrpl_tx_engine::{
    build_amendments_sle, build_enable_amendment_pseudo_tx, create_account_root, feature_ids,
    is_flag_ledger, read_enabled_amendments, read_majorities, update_negative_unl, AmendmentTable,
    ApplyFlags, FeeSettings, Keylet, OpenView, ReadView, Rules, StateBacking, TransactionEngine,
    TxEngineError,
};

use crate::config::ValidatorConfig;
use crate::error::ValidatorError;
use crate::telemetry::{LedgerHistoryEntry, NodeStoreTelemetry};
use crate::tx_store::TxLedgerStore;

/// Ledgers that keep their trees in memory: the LCL, the validated ledger, and one
/// more, which during catch-up is the ledger that was just fetched. A ledger read
/// back from the store shares no node with any other, so this counts whole trees.
/// Keep up to 8 recent CoW-shared tip/fork snapshots in RAM (LCL, validated, and recent
/// neighbors). Consecutive `SHAMap`s share ~99.99% of nodes via `Arc`, so 8 recent snapshots
/// cost ~1 MB extra RAM while eliminating 100s+ `FileNodeStore` reloads on `WrongLedger` switches.
const MAX_IN_MEMORY_SNAPSHOTS: usize = 16;
/// Acquired ledgers within this distance behind `lcl_seq` are kept in the resident CoW cache
/// so recent fork/reorg switches hit RAM; deeper historical backfill ledgers stay disk-only.
const ACQUIRED_TIP_CACHE_WINDOW: u32 = 4;
const MAX_TX_SET_CACHE: usize = 128;
/// Bounded cache of `(LedgerHeader, tx_map)` for Bonneville-backed ledgers so recent
/// headers and tx trees stay resident in RAM (~50 KB each) without holding 20M-node `SHAMap`s.
const MAX_FLAT_TX_CACHE: usize = 64;

fn flat_tx_cache_limit() -> usize {
    if crate::sync::detect_total_ram_gib() <= 8 {
        16
    } else {
        MAX_FLAT_TX_CACHE
    }
}
const VALIDATED_TIP_FILENAME: &str = "validated.dat";
const VALIDATED_TIP_MAGIC: [u8; 4] = *b"XVAL";
const VALIDATED_TIP_LEN: usize = 40;

fn flat_err(err: FlatStateError) -> ValidatorError {
    ValidatorError::Database(err.to_string())
}

fn open_flat(dir: &Path) -> Result<Arc<Mutex<FlatState>>, ValidatorError> {
    let mut cfg = FlatStateConfig::new(dir);
    let ram_gib = crate::sync::detect_total_ram_gib();
    // On <= 8 GiB hosts (e.g. 8 GB Mac mini), use `HashIndexMode::Recent`, 64-ledger
    // retention, and a 65k RecordCache to stay comfortably under ~1 GiB RSS; larger hosts
    // scale RecordCache up to 1M entries for >99% hit rates.
    if ram_gib <= 8 {
        cfg.hash_index = HashIndexMode::Recent;
        cfg.retention = 64;
        cfg.record_cache_capacity = 65_536;
    } else if ram_gib <= 16 {
        cfg.hash_index = HashIndexMode::Full;
        cfg.retention = 128;
        cfg.record_cache_capacity = 131_072;
    } else if ram_gib <= 32 {
        cfg.hash_index = HashIndexMode::Full;
        cfg.retention = 256;
        cfg.record_cache_capacity = 524_288;
    } else {
        cfg.hash_index = HashIndexMode::Full;
        cfg.retention = 256;
        cfg.record_cache_capacity = 1_048_576;
    }
    // Batch disk fsyncs every 8 ledgers (~25s): writes remain immediately durable in the OS
    // page cache across process restarts and flush cleanly on shutdown, while cutting
    // `apply_ledger` latency and `Mutex<FlatState>` hold times by ~4-6x on SSD/APFS hosts.
    cfg.sync = xrpl_bonneville::SyncMode::EveryN(8);
    // Disable synchronous in-band checkpointing inside `apply_ledger`: writing a 1.2 GiB
    // checkpoint.bin on Mainnet blocks `flat.lock()` for ~20s and stalls consensus.
    // `journal.log` + `objects-*.log` remain 100% crash-safe and replay in ~1-3s on restart.
    cfg.checkpoint_every = 0;
    let flat = match FlatState::open(cfg.clone()) {
        Ok(store) => store,
        Err(FlatStateError::NotFound(_)) => FlatState::create(cfg).map_err(flat_err)?,
        Err(err) => return Err(flat_err(err)),
    };
    Ok(Arc::new(Mutex::new(flat)))
}

/// [`StateBacking`] adapter that serves `OpenView` reads and `succ` scans directly
/// from a lock-free Bonneville [`StateSnapshot`] with zero in-RAM `SHAMap`.
pub(crate) struct BonnevilleBacking {
    pub(crate) snap: Arc<StateSnapshot>,
}

/// Builds a throwaway [`OpenView`] directly over an immutable Bonneville [`StateSnapshot`]
/// for lock-free read/simulation RPCs (`simulate`, `ripple_path_find`, and niche state RPCs).
pub(crate) fn open_view_from_bonneville(
    header: &LedgerHeader,
    snap: Arc<StateSnapshot>,
    rules: Rules,
    fees: FeeSettings,
) -> OpenView {
    OpenView::new_open_backed(header, Arc::new(BonnevilleBacking { snap }), rules, fees)
}

impl std::fmt::Debug for BonnevilleBacking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BonnevilleBacking")
            .field("seq", &self.snap.seq())
            .finish_non_exhaustive()
    }
}

impl StateBacking for BonnevilleBacking {
    fn get(&self, key: &[u8; 32]) -> Result<Option<Vec<u8>>, TxEngineError> {
        self.snap
            .get(key)
            .map_err(|_| TxEngineError::InvalidViewOperation("bonneville snapshot get failed"))
    }

    fn succ(&self, key: &[u8; 32], limit: Option<&[u8; 32]>) -> Option<[u8; 32]> {
        self.snap.succ(key, limit).ok().flatten()
    }

    fn root_hash(&self) -> [u8; 32] {
        self.snap.root_hash()
    }
}

#[cfg(target_os = "linux")]
fn trim_allocator() {
    extern "C" {
        fn malloc_trim(pad: usize) -> i32;
    }
    // SAFETY: `malloc_trim(0)` is a thread-safe glibc hint that returns free heap pages to the OS.
    unsafe {
        let _ = malloc_trim(0);
    }
}

#[cfg(not(target_os = "linux"))]
fn trim_allocator() {}

/// Shared lock-free counters for storage and Bonneville persistence telemetry.
#[derive(Debug, Default)]
struct StorageMetrics {
    load_ledger_from_disk_total: AtomicU64,
    last_store_persist_ms: AtomicU64,
    bonneville_latest_seq: AtomicU32,
    bonneville_last_apply_ms: AtomicU64,
    bonneville_last_diff_entries: AtomicUsize,
    close_last_preverify_ms: AtomicU64,
    close_last_tx_exec_ms: AtomicU64,
    close_last_encode_ms: AtomicU64,
}

/// Distinguishes acquired-ledger writes from locally closed ledger writes on `ledger-writer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoreJobKind {
    Acquired,
    Closed,
}

/// Self-contained ledger ready to be persisted off the node event loop.
pub(crate) struct PreparedLedgerStore {
    pub kind: StoreJobKind,
    store: Arc<dyn NodeStore>,
    flat: Option<Arc<Mutex<FlatState>>>,
    metrics: Arc<StorageMetrics>,
    header: LedgerHeader,
    /// `None` when state was already committed directly into Bonneville `FlatState`
    /// during `close_ledger_deferred`, so only `tx_map` + `HotLedger` need to reach `store`.
    state_map: Option<SHAMap>,
    tx_map: SHAMap,
    base: Option<SHAMap>,
    flat_parent: Option<SHAMap>,
    needs_write: bool,
    already_validated: bool,
    allow_replace_latest: bool,
}

/// Output of off-loop ledger persistence, ready for fast in-memory finalization.
pub(crate) struct PersistedLedger {
    pub hash: Hash256,
    pub header: LedgerHeader,
    state_map: Option<SHAMap>,
    tx_map: SHAMap,
    flat_retained: bool,
    already_validated: bool,
}

impl PreparedLedgerStore {
    /// Persists `NodeStore` objects and updates Bonneville flat state. Safe to run
    /// on a dedicated background writer thread so the node event loop never blocks.
    pub(crate) fn persist(self) -> Result<PersistedLedger, ValidatorError> {
        let Self {
            kind: _,
            store,
            flat,
            metrics,
            header,
            state_map,
            tx_map,
            base,
            flat_parent,
            needs_write,
            already_validated,
            allow_replace_latest,
        } = self;
        let hash = header.hash256();
        let mut flat_retained = state_map.is_none();
        if needs_write {
            let started = Instant::now();
            let written = if let Some(ref smap) = state_map {
                if let Some(flat_lock) = &flat {
                    flat_retained = commit_flat_locked(
                        flat_lock,
                        &header,
                        flat_parent.as_ref(),
                        smap,
                        &metrics,
                        allow_replace_latest,
                    )?;
                    save_ledger_header_and_tx_map(store.as_ref(), &header, &tx_map)?
                } else {
                    save_ledger_with_base(store.as_ref(), &header, smap, base.as_ref(), &tx_map)?
                }
            } else {
                save_ledger_header_and_tx_map(store.as_ref(), &header, &tx_map)?
            };
            drop(base);
            drop(flat_parent);
            if written >= 4_096 {
                trim_allocator();
            }
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            metrics
                .last_store_persist_ms
                .store(elapsed_ms, Ordering::Relaxed);
        } else if let Some(flat_lock) = &flat {
            if let Ok(g) = flat_lock.lock() {
                flat_retained = g.root_at(header.ledger_seq) == Some(header.account_hash);
            }
        }
        // Under Bonneville mode, drop `state_map` off the event loop so
        // `handle_stored_ledger` never stalls dropping a large tree or caching
        // pruned `SHAMap` snapshots in `snapshots_by_hash`.
        let state_map = if flat.is_some() {
            drop(state_map);
            None
        } else {
            state_map
        };
        Ok(PersistedLedger {
            hash,
            header,
            state_map,
            tx_map,
            flat_retained,
            already_validated,
        })
    }
}

fn hydrate_shamap_from_flat(
    flat: &FlatState,
    seq: u32,
    expected_root: [u8; 32],
) -> Result<Option<SHAMap>, ValidatorError> {
    if flat.root_at(seq) != Some(expected_root) {
        return Ok(None);
    }
    tracing::warn!(
        seq,
        "hydrating full in-RAM SHAMap from Bonneville FlatState"
    );
    let mut map = SHAMap::new(SHAMapKind::State);
    if expected_root != [0u8; 32] {
        let mut insert_err: Option<ValidatorError> = None;
        let present = flat
            .visit_leaves_at(seq, |key, blob| {
                if insert_err.is_none() {
                    if let Err(e) = map.insert(key, blob) {
                        insert_err = Some(ValidatorError::SHAMap(e));
                    }
                }
                Ok(())
            })
            .map_err(flat_err)?;
        if let Some(err) = insert_err {
            return Err(err);
        }
        if !present {
            return Ok(None);
        }
    }
    map.set_immutable();
    if map.root_hash() != expected_root {
        return Err(ValidatorError::Database(format!(
            "Bonneville hydrated state_map root mismatch at seq {seq}: expected {}, got {}",
            hex::encode_upper(expected_root),
            hex::encode_upper(map.root_hash())
        )));
    }
    Ok(Some(map))
}

/// Loads a snapshot preferring Bonneville `FlatState` over `FileNodeStore`.
/// Returns `Ok(Some((snap, from_nodestore_disk)))` where `from_nodestore_disk` is `true`
/// only when `state_map` had to be reconstructed from `NodeStore` rather than Bonneville.
fn load_snapshot_preferring_flat(
    store: &dyn NodeStore,
    flat: Option<&Mutex<FlatState>>,
    ledger_hash: &[u8; 32],
    base_state: Option<&SHAMap>,
) -> Result<Option<(LedgerSnapshot, bool)>, ValidatorError> {
    let Some((header, tx_map)) = load_ledger_header_and_tx_map(store, ledger_hash)? else {
        return Ok(None);
    };
    if let Some(flat_lock) = flat {
        let hydrated = {
            let guard = flat_lock.lock().map_err(|_| {
                ValidatorError::Database("bonneville flat state lock poisoned".into())
            })?;
            hydrate_shamap_from_flat(&guard, header.ledger_seq, header.account_hash)?
        };
        if let Some(state_map) = hydrated {
            return Ok(Some((
                LedgerSnapshot {
                    header,
                    state_map,
                    tx_map,
                },
                false,
            )));
        }
    }
    let state_map =
        load_shamap_with_base(store, SHAMapKind::State, header.account_hash, base_state)?;
    Ok(Some((
        LedgerSnapshot {
            header,
            state_map,
            tx_map,
        },
        true,
    )))
}

/// Commits `header`'s state into Bonneville `FlatState`.
/// Returns `Ok(true)` if Bonneville now retains `(header.ledger_seq, header.account_hash)`
/// (either freshly committed or already retained), or `Ok(false)` if Bonneville does not
/// retain this ledger.
fn commit_flat_locked(
    flat_lock: &Mutex<FlatState>,
    header: &LedgerHeader,
    parent: Option<&SHAMap>,
    state: &SHAMap,
    metrics: &StorageMetrics,
    allow_replace_latest: bool,
) -> Result<bool, ValidatorError> {
    let mut flat = flat_lock
        .lock()
        .map_err(|_| ValidatorError::Database("bonneville flat state lock poisoned".into()))?;
    let seq = header.ledger_seq;
    let current_seq = flat.latest_seq();
    if current_seq != 0 && seq < current_seq {
        return Ok(flat.root_at(seq) == Some(header.account_hash));
    }
    if current_seq != 0 && seq == current_seq {
        if flat.root_at(seq) == Some(header.account_hash) {
            return Ok(true);
        }
        if !allow_replace_latest {
            tracing::warn!(
                seq,
                "skipping Bonneville same-seq replace for already-validated ledger"
            );
            return Ok(false);
        }
        let started = Instant::now();
        let header_raw = header.encode_raw(false);
        let changes = flat.diff_to_shamap(state).map_err(flat_err)?;
        let count = changes.len();
        flat.replace_latest_ledger(seq, &header_raw, &changes)
            .map_err(flat_err)?;
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        metrics.bonneville_latest_seq.store(seq, Ordering::Relaxed);
        metrics
            .bonneville_last_apply_ms
            .store(elapsed_ms, Ordering::Relaxed);
        metrics
            .bonneville_last_diff_entries
            .store(count, Ordering::Relaxed);
        tracing::info!(
            seq,
            diff_entries = count,
            elapsed_ms,
            "replaced Bonneville latest ledger on same-seq fork recovery"
        );
        return Ok(true);
    }
    let started = Instant::now();
    let header_raw = header.encode_raw(false);

    let needs_bulk_reseed = current_seq == 0
        || (current_seq == 1 && seq > 2)
        || (current_seq > 1
            && state.is_complete()
            && parent.is_none_or(|p| p.root_hash() != flat.root_hash())
            && seq.saturating_sub(current_seq) > 256);

    let diff_count = if needs_bulk_reseed {
        let mut count = 0usize;
        let iter = state.iter().map(|(k, v)| {
            count += 1;
            (*k, v.to_vec())
        });
        tracing::info!(
            seq,
            prev_seq = current_seq,
            "streaming full ledger snapshot into Bonneville FlatState via multi-segment bulk_load"
        );
        flat.reseed_bulk_load(seq, &header_raw, iter)
            .map_err(flat_err)?;
        count
    } else {
        let changes: Vec<([u8; 32], Option<Vec<u8>>)> = match parent {
            Some(p) if p.root_hash() == flat.root_hash() => p
                .diff(state)
                .into_iter()
                .map(|item| (item.key, item.new_data))
                .collect(),
            _ => flat.diff_to_shamap(state).map_err(flat_err)?,
        };
        let count = changes.len();
        match flat.apply_ledger(seq, &header_raw, &changes) {
            Ok(_) => count,
            Err(xrpl_bonneville::FlatStateError::Limit(msg)) => {
                if !state.is_complete() {
                    return Err(flat_err(FlatStateError::Limit(msg)));
                }
                tracing::info!(
                    seq,
                    diff_count = count,
                    error = %msg,
                    "single-ledger Bonneville batch exceeded segment limit; reseeding via multi-segment bulk_load"
                );
                let mut reseed_count = 0usize;
                let iter = state.iter().map(|(k, v)| {
                    reseed_count += 1;
                    (*k, v.to_vec())
                });
                flat.reseed_bulk_load(seq, &header_raw, iter)
                    .map_err(flat_err)?;
                reseed_count
            }
            Err(e) => return Err(flat_err(e)),
        }
    };
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    metrics.bonneville_latest_seq.store(seq, Ordering::Relaxed);
    metrics
        .bonneville_last_apply_ms
        .store(elapsed_ms, Ordering::Relaxed);
    metrics
        .bonneville_last_diff_entries
        .store(diff_count, Ordering::Relaxed);
    Ok(true)
}

/// Returns the deterministic XRPL genesis account ID (`rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh`).
#[must_use]
pub fn genesis_account_id() -> AccountId {
    let seed = Seed::from_passphrase("masterpassphrase");
    let (pk, _) = seed
        .derive_account_keypair(KeyType::Secp256k1)
        .expect("masterpassphrase derives valid secp256k1 keypair");
    pk.account_id()
}

/// Manages closed/validated ledger snapshots, `NodeStore` persistence, `AmendmentTable`,
/// and `FeeSettings`, implementing `LedgerExecutor` and `ConsensusAdaptor`.
pub struct LedgerManager {
    store: Arc<dyn NodeStore>,
    tx_store: Option<Arc<TxLedgerStore>>,
    /// Primary account-state engine (`xrpl-bonneville::FlatState`).
    flat: Option<Arc<Mutex<FlatState>>>,
    /// Concurrent by-hash node lookup handle for `local_node_source` (never acquires `flat` mutex).
    flat_lookup: Option<NodeLookupHandle>,
    memory_store: Option<Arc<MemoryNodeStore>>,
    snapshots_by_hash: HashMap<Hash256, LedgerSnapshot>,
    snapshot_order: VecDeque<Hash256>,
    /// Lightweight `(LedgerHeader, tx_map)` cache for Bonneville-backed ledgers so
    /// headers and tx trees stay resident (~50 KB each) without holding 20M-node `SHAMap`s.
    flat_tx_cache: HashMap<Hash256, (LedgerHeader, SHAMap)>,
    flat_tx_order: VecDeque<Hash256>,
    /// Closed ledgers queued for the off-loop `ledger-writer` thread; kept pinned in RAM
    /// until persisted so reads and validation never miss a ledger before it reaches disk.
    pending_persist: HashMap<Hash256, LedgerSnapshot>,
    /// Bonneville-backed closed ledgers whose `tx_map` + `HotLedger` header are queued
    /// for off-loop persistence on `ledger-writer`.
    pending_flat_persist: HashSet<Hash256>,
    /// Validated tip waiting for its closed ledger to finish off-loop persistence before
    /// updating `validated.dat` on disk.
    deferred_validated_tip: Option<(u32, Hash256)>,
    seq_to_hash: BTreeMap<u32, Hash256>,
    validated_seqs: BTreeSet<u32>,
    lcl_hash: Hash256,
    lcl_seq: u32,
    validated_hash: Hash256,
    validated_seq: u32,
    durable_validated_hash: Hash256,
    durable_validated_seq: u32,
    amendment_table: AmendmentTable,
    fees: FeeSettings,
    network_id: Option<u32>,
    tx_sets_cache: HashMap<Hash256, TxSet>,
    tx_sets_order: VecDeque<Hash256>,
    tx_set_node_cache: SHAMapNodeCache,
    validated_meta_path: Option<PathBuf>,
    store_metrics: Arc<StorageMetrics>,
}

impl std::fmt::Debug for LedgerManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LedgerManager")
            .field("lcl_seq", &self.lcl_seq)
            .field("lcl_hash", &self.lcl_hash)
            .field("validated_seq", &self.validated_seq)
            .field("validated_hash", &self.validated_hash)
            .finish_non_exhaustive()
    }
}

impl LedgerManager {
    /// Initializes a fresh Genesis Ledger 1 (`--start`) or loads persisted state (`!--start`)
    /// from `FileNodeStore`.
    pub fn open_or_init(cfg: &ValidatorConfig) -> Result<Self, ValidatorError> {
        let mut amendment_table = build_amendment_table(cfg);
        let db_dir = &cfg.resolved_node_db_path;

        let validated_meta_path = Some(db_dir.join(VALIDATED_TIP_FILENAME));

        if !cfg.node_db.db_type.eq_ignore_ascii_case("bonneville") {
            return Err(ValidatorError::Config(format!(
                "node_db type `{}` is not opened; use type=bonneville",
                cfg.node_db.db_type
            )));
        }
        if cfg.bootstrap_ledger.is_some() && (cfg.start_fresh || cfg.standalone) {
            return Err(ValidatorError::Config(
                "bootstrap ledger cannot be combined with --start or --standalone".into(),
            ));
        }
        let tx_online_delete = match cfg.node_db.online_delete {
            Some(0) => None,
            Some(n) => Some(n),
            None => Some(crate::tx_store::DEFAULT_TX_STORE_ONLINE_DELETE),
        };
        if cfg.start_fresh {
            reset_node_db_dir(db_dir)?;
            let tx_handle = Arc::new(TxLedgerStore::open_with_retention(
                db_dir,
                tx_online_delete,
            )?);
            let store: Arc<dyn NodeStore> = Arc::clone(&tx_handle) as Arc<dyn NodeStore>;
            Self::init_genesis_with_store(
                store,
                Some(tx_handle),
                Some(open_flat(db_dir)?),
                None,
                amendment_table,
                cfg.fees,
                cfg.network_id,
                validated_meta_path,
            )
        } else {
            let has_db = TxLedgerStore::has_files(db_dir)
                || db_dir.join("journal.log").exists()
                || db_dir.join("checkpoint.bin").exists();
            if !has_db && cfg.bootstrap_ledger.is_none() {
                return Err(ValidatorError::Database(format!(
                    "no existing Bonneville ledger database at `{}`; pass --start to initialize genesis",
                    db_dir.display()
                )));
            }
            let tx_handle = Arc::new(TxLedgerStore::open_with_retention(
                db_dir,
                tx_online_delete,
            )?);
            let store: Arc<dyn NodeStore> = Arc::clone(&tx_handle) as Arc<dyn NodeStore>;
            let flat = open_flat(db_dir)?;
            let flat_lookup = flat.lock().ok().map(|g| g.node_lookup_handle());
            let flat_empty = flat.lock().ok().is_none_or(|g| g.latest_seq() == 0);
            if cfg.bootstrap_ledger.is_some()
                && flat_empty
                && read_validated_tip(&db_dir.join(VALIDATED_TIP_FILENAME))?.is_none()
                && store.fetch_ledger_hash_by_seq(1)?.is_none()
            {
                return Ok(Self {
                    store,
                    tx_store: Some(tx_handle),
                    flat: Some(flat),
                    flat_lookup,
                    memory_store: None,
                    snapshots_by_hash: HashMap::new(),
                    snapshot_order: VecDeque::new(),
                    flat_tx_cache: HashMap::new(),
                    flat_tx_order: VecDeque::new(),
                    pending_persist: HashMap::new(),
                    pending_flat_persist: HashSet::new(),
                    deferred_validated_tip: None,
                    seq_to_hash: BTreeMap::new(),
                    validated_seqs: BTreeSet::new(),
                    lcl_hash: Hash256::ZERO,
                    lcl_seq: 0,
                    validated_hash: Hash256::ZERO,
                    validated_seq: 0,
                    durable_validated_hash: Hash256::ZERO,
                    durable_validated_seq: 0,
                    amendment_table,
                    fees: cfg.fees,
                    network_id: cfg.network_id,
                    tx_sets_cache: HashMap::new(),
                    tx_sets_order: VecDeque::new(),
                    tx_set_node_cache: SHAMapNodeCache::new(SHAMapKind::TransactionNoMeta, 8_192),
                    validated_meta_path,
                    store_metrics: Arc::new(StorageMetrics::default()),
                });
            }
            Self::load_existing_from_store(
                store,
                Some(tx_handle),
                Some(flat),
                None,
                &mut amendment_table,
                cfg.fees,
                cfg.network_id,
                validated_meta_path,
            )
        }
    }

    /// Creates an in-memory `LedgerManager` anchored at Genesis Ledger 1 (useful in unit tests).
    pub fn new_in_memory_genesis(
        amendments: &[(Hash256, String)],
        fees: FeeSettings,
        network_id: Option<u32>,
    ) -> Result<Self, ValidatorError> {
        let mut table = AmendmentTable::new();
        table.apply_config_amendments(amendments);
        let mem_handle = Arc::new(MemoryNodeStore::new());
        let store: Arc<dyn NodeStore> = Arc::clone(&mem_handle) as Arc<dyn NodeStore>;
        Self::init_genesis_with_store(
            store,
            None,
            None,
            Some(mem_handle),
            table,
            fees,
            network_id,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn init_genesis_with_store(
        store: Arc<dyn NodeStore>,
        tx_store: Option<Arc<TxLedgerStore>>,
        flat: Option<Arc<Mutex<FlatState>>>,
        memory_store: Option<Arc<MemoryNodeStore>>,
        amendment_table: AmendmentTable,
        fees: FeeSettings,
        network_id: Option<u32>,
        validated_meta_path: Option<PathBuf>,
    ) -> Result<Self, ValidatorError> {
        let rules = amendment_table.rules();
        let mut view = OpenView::genesis(rules.clone(), fees, false);

        let genesis_id = genesis_account_id();
        let acct_sle = create_account_root(genesis_id, K_MAX_NATIVE_N, 1)?;
        view.raw_insert(Keylet::account(&genesis_id).key, &acct_sle)?;

        let fees_sle = fees.to_sle(rules.enabled(&feature_ids::XRP_FEES))?;
        view.raw_insert(Keylet::fees().key, &fees_sle)?;

        let enabled_ids: Vec<Hash256> = amendment_table
            .all_states()
            .into_iter()
            .filter(|e| e.enabled)
            .map(|e| e.id)
            .collect();
        // Match rippled's Ledger::Ledger(create_genesis_t): only insert the
        // ltAMENDMENTS SLE when at least one amendment is enabled. An empty
        // Amendments SLE (sfLedgerEntryType + sfFlags) serializes to only 8
        // bytes, which rippled rejects on wire sync (kMinShaMapItemBytes = 12).
        if !enabled_ids.is_empty() {
            let amend_sle = build_amendments_sle(&enabled_ids, &[])?;
            view.raw_insert(Keylet::amendments().key, &amend_sle)?;
        }

        let mut header = view.close(0, 10, 0);
        header.accepted = true;
        header.validated = true;

        let mut state_map = view.state_map().clone();
        let mut tx_map = view.tx_map().clone();
        state_map.set_immutable();
        tx_map.set_immutable();

        let store_metrics = Arc::new(StorageMetrics::default());
        let flat_retained = if let Some(flat_lock) = &flat {
            commit_flat_locked(flat_lock, &header, None, &state_map, &store_metrics, true)?
        } else {
            false
        };
        if flat_retained {
            save_ledger_header_and_tx_map(store.as_ref(), &header, &tx_map)?;
        } else {
            save_ledger(store.as_ref(), &header, &state_map, &tx_map)?;
        }
        store.sync()?;

        let flat_lookup = flat
            .as_ref()
            .and_then(|f| f.lock().ok().map(|g| g.node_lookup_handle()));
        let lcl_hash = header.hash256();
        let mut mgr = Self {
            store,
            tx_store,
            flat,
            flat_lookup,
            memory_store,
            snapshots_by_hash: HashMap::new(),
            snapshot_order: VecDeque::new(),
            flat_tx_cache: HashMap::new(),
            flat_tx_order: VecDeque::new(),
            pending_persist: HashMap::new(),
            pending_flat_persist: HashSet::new(),
            deferred_validated_tip: None,
            seq_to_hash: BTreeMap::new(),
            validated_seqs: BTreeSet::new(),
            lcl_hash,
            lcl_seq: 1,
            validated_hash: lcl_hash,
            validated_seq: 1,
            durable_validated_hash: lcl_hash,
            durable_validated_seq: 1,
            amendment_table,
            fees,
            network_id,
            tx_sets_cache: HashMap::new(),
            tx_sets_order: VecDeque::new(),
            tx_set_node_cache: SHAMapNodeCache::new(SHAMapKind::TransactionNoMeta, 8_192),
            validated_meta_path,
            store_metrics,
        };
        mgr.seq_to_hash.insert(1, lcl_hash);
        mgr.validated_seqs.insert(1);
        if flat_retained {
            mgr.cache_flat_tx(lcl_hash, header, tx_map);
        } else {
            let snap = LedgerSnapshot {
                header,
                state_map,
                tx_map,
            };
            mgr.cache_snapshot(lcl_hash, snap);
        }
        mgr.try_persist_validated_tip()?;
        Ok(mgr)
    }

    #[allow(clippy::too_many_arguments)]
    fn load_existing_from_store(
        store: Arc<dyn NodeStore>,
        tx_store: Option<Arc<TxLedgerStore>>,
        flat: Option<Arc<Mutex<FlatState>>>,
        memory_store: Option<Arc<MemoryNodeStore>>,
        amendment_table: &mut AmendmentTable,
        default_fees: FeeSettings,
        network_id: Option<u32>,
        validated_meta_path: Option<PathBuf>,
    ) -> Result<Self, ValidatorError> {
        let validated_tip = match validated_meta_path.as_deref() {
            Some(path) => read_validated_tip(path)?,
            None => None,
        };

        let (max_seq, max_hash, mut header, tx_map, seq_to_hash, validated_seqs) = if let Some((
            val_seq,
            val_hash,
        )) =
            validated_tip
        {
            let loaded = match load_ledger_header_and_tx_map(store.as_ref(), &val_hash.0) {
                    Ok(Some((hdr, tm))) if hdr.ledger_seq == val_seq => Some((val_seq, val_hash, hdr, tm)),
                    other => {
                        if let Some(flat_lock) = &flat {
                            if let Ok(g) = flat_lock.lock() {
                                let flat_seq = g.latest_seq();
                                if let Some(raw_hdr) = (flat_seq > 0).then(|| g.header_at(flat_seq)).flatten() {
                                    if let Ok(flat_hdr) = LedgerHeader::decode_raw(raw_hdr, false) {
                                        if flat_hdr.ledger_seq == flat_seq
                                            && g.root_at(flat_seq) == Some(flat_hdr.account_hash)
                                        {
                                            let flat_hash = flat_hdr.hash256();
                                            tracing::warn!(
                                                validated_seq = val_seq,
                                                bonneville_seq = flat_seq,
                                                hash = %flat_hash,
                                                "validated.dat tip unavailable in NodeStore; booting from Bonneville latest retained ledger"
                                            );
                                            let flat_tx_map = load_ledger_header_and_tx_map(
                                                store.as_ref(),
                                                &flat_hash.0,
                                            )
                                            .ok()
                                            .flatten()
                                            .map(|(_, tm)| tm)
                                            .unwrap_or_else(|| {
                                                let mut m = SHAMap::new(SHAMapKind::TransactionWithMeta);
                                                m.set_immutable();
                                                m
                                            });
                                            Some((flat_seq, flat_hash, flat_hdr, flat_tx_map))
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                        .or_else(|| {
                            if let Err(ref e) = other {
                                tracing::error!(error = %e, "failed to load validated tip from NodeStore");
                            }
                            None
                        })
                    }
                };
            let (val_seq, val_hash, mut hdr, tx_map) = loaded.ok_or_else(|| {
                    ValidatorError::Database(format!(
                        "persisted validated ledger seq {val_seq} ({val_hash}) is missing from NodeStore and Bonneville"
                    ))
                })?;
            hdr.accepted = true;
            hdr.validated = true;

            let mut seq_to_hash = BTreeMap::new();
            let mut validated_seqs = BTreeSet::new();
            seq_to_hash.insert(val_seq, val_hash);
            validated_seqs.insert(val_seq);

            let mut cur_seq = val_seq;
            let mut parent_hash = hdr.parent_hash;
            while cur_seq > 1 && parent_hash != [0u8; 32] {
                let Some(obj) = store.fetch(&parent_hash)? else {
                    break;
                };
                if obj.object_type != NodeObjectType::HotLedger {
                    break;
                }
                let phdr = LedgerHeader::decode_prefixed(&obj.data, false)?;
                if phdr.hash != parent_hash || phdr.ledger_seq != cur_seq - 1 {
                    break;
                }
                seq_to_hash.insert(phdr.ledger_seq, Hash256(parent_hash));
                validated_seqs.insert(phdr.ledger_seq);
                cur_seq = phdr.ledger_seq;
                parent_hash = phdr.parent_hash;
            }

            (val_seq, val_hash, hdr, tx_map, seq_to_hash, validated_seqs)
        } else if let Some(raw_hash) = store.fetch_ledger_hash_by_seq(1)? {
            let gen_hash = Hash256(raw_hash);
            let (mut hdr, tx_map) = load_ledger_header_and_tx_map(store.as_ref(), &gen_hash.0)?
                .ok_or_else(|| {
                    ValidatorError::Database(format!(
                        "genesis ledger 1 ({gen_hash}) is missing from NodeStore"
                    ))
                })?;
            if hdr.ledger_seq != 1 {
                return Err(ValidatorError::Database(format!(
                    "genesis ledger seq mismatch: expected 1, found {}",
                    hdr.ledger_seq
                )));
            }
            // M4f carryover note #1: LedgerHeader::decode_raw clears in-memory accepted/validated flags.
            hdr.accepted = true;
            hdr.validated = true;
            let mut seq_to_hash = BTreeMap::new();
            let mut validated_seqs = BTreeSet::new();
            seq_to_hash.insert(1, gen_hash);
            validated_seqs.insert(1);
            (1u32, gen_hash, hdr, tx_map, seq_to_hash, validated_seqs)
        } else if let Some((flat_seq, flat_hash, mut flat_hdr, flat_tx_map)) =
            flat.as_ref().and_then(|flat_lock| {
                let g = flat_lock.lock().ok()?;
                let flat_seq = g.latest_seq();
                if flat_seq == 0 {
                    return None;
                }
                let flat_hdr_bytes = g.header_at(flat_seq)?;
                let flat_hdr = LedgerHeader::decode_raw(flat_hdr_bytes, false).ok()?;
                if flat_hdr.ledger_seq != flat_seq
                    || g.root_at(flat_seq) != Some(flat_hdr.account_hash)
                {
                    return None;
                }
                let flat_hash = Hash256(flat_hdr.hash);
                let flat_tx_map = load_ledger_header_and_tx_map(store.as_ref(), &flat_hash.0)
                    .ok()
                    .flatten()
                    .map(|(_, tm)| tm)
                    .unwrap_or_else(|| {
                        let mut m = SHAMap::new(SHAMapKind::TransactionWithMeta);
                        m.set_immutable();
                        m
                    });
                Some((flat_seq, flat_hash, flat_hdr, flat_tx_map))
            })
        {
            tracing::info!(
                flat_seq,
                flat_hash = %flat_hash,
                "no validated.dat or genesis ledger; booting directly from latest Bonneville ledger"
            );
            flat_hdr.accepted = true;
            flat_hdr.validated = true;
            let mut seq_to_hash = BTreeMap::new();
            let mut validated_seqs = BTreeSet::new();
            seq_to_hash.insert(flat_seq, flat_hash);
            validated_seqs.insert(flat_seq);
            (
                flat_seq,
                flat_hash,
                flat_hdr,
                flat_tx_map,
                seq_to_hash,
                validated_seqs,
            )
        } else {
            return Err(ValidatorError::Database(
                    "persisted database contains no validated tip or genesis ledger; pass --start to initialize genesis"
                        .to_owned(),
                ));
        };

        header.accepted = true;
        header.validated = true;

        // If Bonneville retains this ledger, boot directly onto Bonneville without
        // hydrating a 20M-node `SHAMap` into RAM. If `validated.dat` points to a
        // ledger whose state is missing from both Bonneville and `FileNodeStore`
        // (e.g. a same-seq fork before shutdown), fall back to Bonneville's own
        // latest retained ledger so startup never brick-loops.
        let mut max_seq = max_seq;
        let mut max_hash = max_hash;
        let mut tx_map = tx_map;
        let mut seq_to_hash = seq_to_hash;
        let mut validated_seqs = validated_seqs;

        let flat_backing: Option<Arc<dyn StateBacking>> = flat.as_ref().and_then(|flat_lock| {
            let g = flat_lock.lock().ok()?;
            if g.root_at(header.ledger_seq) == Some(header.account_hash) {
                if let Some(snap) = g.snapshot_at(header.ledger_seq) {
                    return Some(Arc::new(BonnevilleBacking { snap }) as Arc<dyn StateBacking>);
                }
            }
            let flat_seq = g.latest_seq();
            if flat_seq == 0 {
                return None;
            }
            let raw_hdr = g.header_at(flat_seq)?;
            let mut flat_hdr = LedgerHeader::decode_raw(raw_hdr, false).ok()?;
            if flat_hdr.ledger_seq != flat_seq || g.root_at(flat_seq) != Some(flat_hdr.account_hash)
            {
                return None;
            }
            flat_hdr.accepted = true;
            flat_hdr.validated = true;
            let flat_hash = flat_hdr.hash256();
            tracing::warn!(
                validated_seq = max_seq,
                bonneville_seq = flat_seq,
                hash = %flat_hash,
                "validated.dat tip state absent from NodeStore/Bonneville; booting from Bonneville latest retained ledger"
            );
            let flat_tx_map = load_ledger_header_and_tx_map(store.as_ref(), &flat_hash.0)
                .ok()
                .flatten()
                .map(|(_, tm)| tm)
                .unwrap_or_else(|| {
                    let mut m = SHAMap::new(SHAMapKind::TransactionWithMeta);
                    m.set_immutable();
                    m
                });
            header = flat_hdr;
            tx_map = flat_tx_map;
            max_seq = flat_seq;
            max_hash = flat_hash;
            seq_to_hash.clear();
            validated_seqs.clear();
            seq_to_hash.insert(flat_seq, flat_hash);
            validated_seqs.insert(flat_seq);
            g.snapshot_at(header.ledger_seq)
                .map(|snap| Arc::new(BonnevilleBacking { snap }) as Arc<dyn StateBacking>)
        });

        let (tmp_view, full_snap) = if let Some(backing) = flat_backing {
            tracing::info!(
                seq = max_seq,
                hash = %max_hash,
                "booted directly from Bonneville FlatState without in-RAM SHAMap"
            );
            (
                OpenView::from_backing(
                    header.clone(),
                    backing,
                    tx_map.clone(),
                    amendment_table.rules(),
                    default_fees,
                    false,
                ),
                None,
            )
        } else {
            let state_map = load_shamap_with_base(
                store.as_ref(),
                SHAMapKind::State,
                header.account_hash,
                None,
            )?;
            let snap = LedgerSnapshot {
                header: header.clone(),
                state_map,
                tx_map: tx_map.clone(),
            };
            (
                OpenView::from_maps(
                    snap.header.clone(),
                    snap.state_map.clone(),
                    snap.tx_map.clone(),
                    amendment_table.rules(),
                    default_fees,
                    false,
                ),
                Some(snap),
            )
        };
        amendment_table.sync_from_ledger(&tmp_view)?;
        let fees = match tmp_view.read(&Keylet::fees())? {
            Some(sle) => FeeSettings::from_sle(&sle)?,
            None => default_fees,
        };

        let store_metrics = Arc::new(StorageMetrics::default());
        if let Some(flat_lock) = &flat {
            if let Ok(g) = flat_lock.lock() {
                store_metrics
                    .bonneville_latest_seq
                    .store(g.latest_seq(), Ordering::Relaxed);
            }
        }
        let flat_lookup = flat
            .as_ref()
            .and_then(|f| f.lock().ok().map(|g| g.node_lookup_handle()));
        let mut mgr = Self {
            store,
            tx_store,
            flat,
            flat_lookup,
            memory_store,
            snapshots_by_hash: HashMap::new(),
            snapshot_order: VecDeque::new(),
            flat_tx_cache: HashMap::new(),
            flat_tx_order: VecDeque::new(),
            pending_persist: HashMap::new(),
            pending_flat_persist: HashSet::new(),
            deferred_validated_tip: None,
            seq_to_hash,
            validated_seqs,
            lcl_hash: max_hash,
            lcl_seq: max_seq,
            validated_hash: max_hash,
            validated_seq: max_seq,
            durable_validated_hash: max_hash,
            durable_validated_seq: max_seq,
            amendment_table: amendment_table.clone(),
            fees,
            network_id,
            tx_sets_cache: HashMap::new(),
            tx_sets_order: VecDeque::new(),
            tx_set_node_cache: SHAMapNodeCache::new(SHAMapKind::TransactionNoMeta, 8_192),
            validated_meta_path,
            store_metrics,
        };
        if let Some(snap) = full_snap {
            mgr.cache_snapshot(max_hash, snap);
        } else {
            mgr.cache_flat_tx(max_hash, header, tx_map);
        }
        Ok(mgr)
    }

    fn cache_snapshot(&mut self, hash: Hash256, snap: LedgerSnapshot) {
        if !self.snapshots_by_hash.contains_key(&hash) {
            while self.snapshot_order.len() >= MAX_IN_MEMORY_SNAPSHOTS {
                // The LCL and the validated ledger stay. Evict the lowest-sequence other
                // entry first so older ledgers always leave before recent tip/fork snapshots.
                let Some((pos, _)) = self
                    .snapshot_order
                    .iter()
                    .enumerate()
                    .filter(|(_, h)| **h != self.lcl_hash && **h != self.validated_hash)
                    .min_by_key(|(_, h)| {
                        self.snapshots_by_hash
                            .get(*h)
                            .map_or(0, |s| s.header.ledger_seq)
                    })
                else {
                    break;
                };
                if let Some(evict) = self.snapshot_order.remove(pos) {
                    self.snapshots_by_hash.remove(&evict);
                }
            }
            self.snapshot_order.push_back(hash);
        }
        self.snapshots_by_hash.insert(hash, snap);
    }

    fn cache_flat_tx(&mut self, hash: Hash256, header: LedgerHeader, tx_map: SHAMap) {
        if !self.flat_tx_cache.contains_key(&hash) {
            let limit = flat_tx_cache_limit();
            while self.flat_tx_order.len() >= limit {
                let Some((pos, _)) = self
                    .flat_tx_order
                    .iter()
                    .enumerate()
                    .find(|(_, h)| **h != self.lcl_hash && **h != self.validated_hash)
                else {
                    break;
                };
                if let Some(evict) = self.flat_tx_order.remove(pos) {
                    self.flat_tx_cache.remove(&evict);
                }
            }
            self.flat_tx_order.push_back(hash);
        }
        self.flat_tx_cache.insert(hash, (header, tx_map));
    }

    /// Returns a [`StateSnapshot`] for `header` if Bonneville retains `(seq, account_hash)`.
    fn flat_snapshot_for(&self, header: &LedgerHeader) -> Option<Arc<StateSnapshot>> {
        if let Some(snap) = self
            .flat_lookup
            .as_ref()
            .and_then(NodeLookupHandle::latest_snapshot)
        {
            if snap.seq() == header.ledger_seq && snap.root_hash() == header.account_hash {
                return Some(snap);
            }
        }
        let flat_lock = self.flat.as_ref()?;
        let guard = flat_lock.lock().ok()?;
        if guard.root_at(header.ledger_seq) != Some(header.account_hash) {
            return None;
        }
        guard.snapshot_at(header.ledger_seq)
    }

    fn flat_backing_for(&self, header: &LedgerHeader) -> Option<Arc<dyn StateBacking>> {
        let snap = self.flat_snapshot_for(header)?;
        Some(Arc::new(BonnevilleBacking { snap }) as Arc<dyn StateBacking>)
    }

    /// Serves a single state tree node in `rippled` wire format directly from Bonneville
    /// if Bonneville retains `(header.ledger_seq, header.account_hash)`.
    #[must_use]
    pub fn flat_node_by_id(&self, header: &LedgerHeader, id: &NodeId) -> Option<Vec<u8>> {
        let flat_lock = self.flat.as_ref()?;
        let guard = flat_lock.lock().ok()?;
        if guard.root_at(header.ledger_seq) != Some(header.account_hash) {
            return None;
        }
        guard.node_by_id(header.ledger_seq, id).ok().flatten()
    }

    /// Returns `true` if Bonneville is the sole owner of account state (no `state_map`
    /// persistence to `store`).
    #[must_use]
    pub fn uses_bonneville_only_state(&self) -> bool {
        self.flat.is_some()
    }

    /// Returns `true` if Bonneville retains `(header.ledger_seq, header.account_hash)`.
    #[must_use]
    pub fn flat_retains_header(&self, header: &LedgerHeader) -> bool {
        self.flat
            .as_ref()
            .and_then(|f| f.lock().ok())
            .is_some_and(|g| g.root_at(header.ledger_seq) == Some(header.account_hash))
    }

    /// Returns the resident `tx_map` for `hash` if cached in `snapshots_by_hash`,
    /// `pending_persist`, or `flat_tx_cache`.
    #[must_use]
    pub fn get_resident_tx_map(&self, hash: &Hash256) -> Option<SHAMap> {
        if let Some(snap) = self
            .snapshots_by_hash
            .get(hash)
            .or_else(|| self.pending_persist.get(hash))
        {
            return Some(snap.tx_map.clone());
        }
        self.flat_tx_cache.get(hash).map(|(_, tx)| tx.clone())
    }

    /// Hashes of the ledgers whose trees are held in memory.
    #[must_use]
    pub fn resident_snapshots(&self) -> Vec<Hash256> {
        self.snapshot_order.iter().copied().collect()
    }

    /// Returns a reference to the active [`AmendmentTable`].
    #[must_use]
    pub const fn amendment_table(&self) -> &AmendmentTable {
        &self.amendment_table
    }

    /// Returns a mutable reference to the active [`AmendmentTable`].
    pub fn amendment_table_mut(&mut self) -> &mut AmendmentTable {
        &mut self.amendment_table
    }

    /// Returns the current [`Rules`] derived from enabled amendments.
    #[must_use]
    pub fn rules(&self) -> Rules {
        self.amendment_table.rules()
    }

    /// Returns the active [`FeeSettings`].
    #[must_use]
    pub const fn fees(&self) -> FeeSettings {
        self.fees
    }

    /// Returns the configured optional network ID.
    #[must_use]
    pub const fn network_id(&self) -> Option<u32> {
        self.network_id
    }

    /// Returns `(lcl_seq, lcl_hash)`.
    #[must_use]
    pub const fn lcl(&self) -> (u32, Hash256) {
        (self.lcl_seq, self.lcl_hash)
    }

    /// Returns `(validated_seq, validated_hash)`.
    #[must_use]
    pub const fn validated(&self) -> (u32, Hash256) {
        (self.validated_seq, self.validated_hash)
    }

    /// Returns `(durable_validated_seq, durable_validated_hash)` — the highest validated tip
    /// whose backing ledger and `validated.dat` metadata have completed synchronous persistence.
    #[must_use]
    pub const fn durable_validated(&self) -> (u32, Hash256) {
        (self.durable_validated_seq, self.durable_validated_hash)
    }

    /// Captures immutable, lock-free Bonneville [`xrpl_bonneville::StateSnapshot`]s for
    /// multiple `(seq, hash)` entries in a single lock acquisition, sharing one
    /// [`ArenaSnapshot`] across all returned snapshots and decoding headers from RAM.
    #[must_use]
    pub fn state_snapshots_for_entries(
        &self,
        entries: &[(u32, Hash256)],
    ) -> Vec<Option<(LedgerHeader, Arc<xrpl_bonneville::StateSnapshot>)>> {
        if entries.is_empty() {
            return Vec::new();
        }
        let Some(flat_lock) = self.flat.as_ref() else {
            return vec![None; entries.len()];
        };
        let seqs: Vec<u32> = entries.iter().map(|&(seq, _)| seq).collect();
        let snaps = {
            let Ok(guard) = flat_lock.lock() else {
                return vec![None; entries.len()];
            };
            guard.snapshots_at(&seqs)
        };
        entries
            .iter()
            .zip(snaps)
            .map(|(&(seq, hash), snap_opt)| {
                let snap = snap_opt?;
                let mut header = if let Some(cached) = self
                    .snapshots_by_hash
                    .get(&hash)
                    .or_else(|| self.pending_persist.get(&hash))
                {
                    cached.header.clone()
                } else if let Some((hdr, _)) = self.flat_tx_cache.get(&hash) {
                    hdr.clone()
                } else {
                    LedgerHeader::decode_raw(snap.header(), false).ok()?
                };
                if header.ledger_seq != seq
                    || header.hash != hash.0
                    || snap.root_hash() != header.account_hash
                {
                    return None;
                }
                header.accepted = true;
                header.validated = self.is_hash_validated(seq, &hash);
                Some((header, snap))
            })
            .collect()
    }

    /// Captures an immutable, lock-free Bonneville [`xrpl_bonneville::StateSnapshot`] for the
    /// ledger identified by `hash` if Bonneville retains it and its root matches the header.
    #[must_use]
    pub fn state_snapshot_for_hash(
        &self,
        hash: &Hash256,
    ) -> Option<(LedgerHeader, Arc<xrpl_bonneville::StateSnapshot>)> {
        let header = self.get_header(hash)?;
        let flat_lock = self.flat.as_ref()?;
        let guard = flat_lock.lock().ok()?;
        let snap = guard.snapshot_at(header.ledger_seq)?;
        if snap.root_hash() != header.account_hash {
            return None;
        }
        Some((header, snap))
    }

    /// Captures an immutable, lock-free Bonneville [`xrpl_bonneville::StateSnapshot`] for `seq`.
    #[must_use]
    pub fn state_snapshot_for_seq(
        &self,
        seq: u32,
    ) -> Option<(LedgerHeader, Arc<xrpl_bonneville::StateSnapshot>)> {
        let hash = self.hash_for_seq(seq)?;
        self.state_snapshot_for_hash(&hash)
    }

    /// Captures an immutable, lock-free Bonneville [`xrpl_bonneville::StateSnapshot`] for the
    /// current validated tip if Bonneville retains it and its root matches the validated header.
    #[must_use]
    pub fn validated_state_snapshot(
        &self,
    ) -> Option<(LedgerHeader, Arc<xrpl_bonneville::StateSnapshot>)> {
        let (header, snap) = self.state_snapshot_for_hash(&self.validated_hash)?;
        (header.ledger_seq == self.validated_seq).then_some((header, snap))
    }

    /// Returns `true` if Bonneville flat state storage is enabled on this manager.
    #[must_use]
    pub(crate) fn has_bonneville(&self) -> bool {
        self.flat.is_some()
    }

    /// Returns a cloned handle to the underlying Bonneville `FlatState` when enabled,
    /// allowing off-loop background compaction without touching the consensus event loop.
    #[must_use]
    pub(crate) fn flat_state(&self) -> Option<Arc<Mutex<FlatState>>> {
        if !self.has_bonneville() {
            return None;
        }
        self.flat.as_ref().map(Arc::clone)
    }

    /// Returns a cloned handle to the underlying transaction/header [`NodeStore`].
    #[must_use]
    pub(crate) fn tx_store(&self) -> Arc<dyn NodeStore> {
        Arc::clone(&self.store)
    }

    /// Returns up to `max_len` most recent validated `(seq, hash)` entries in ascending seq order.
    #[must_use]
    pub(crate) fn recent_validated_window(&self, max_len: usize) -> Vec<(u32, Hash256)> {
        let mut out: Vec<(u32, Hash256)> = self
            .validated_seqs
            .iter()
            .rev()
            .take(max_len)
            .filter_map(|&seq| self.seq_to_hash.get(&seq).map(|&h| (seq, h)))
            .collect();
        out.reverse();
        out
    }

    /// Begins a two-phase background Bonneville compaction pass if any segment meets `opts`.
    #[cfg(test)]
    pub(crate) fn begin_bonneville_compaction(
        &self,
        opts: CompactOptions,
    ) -> Result<Option<CompactionJob>, ValidatorError> {
        if !self.has_bonneville() {
            return Ok(None);
        }
        let Some(flat_lock) = &self.flat else {
            return Ok(None);
        };
        let mut guard = flat_lock
            .lock()
            .map_err(|_| ValidatorError::Database("bonneville flat state lock poisoned".into()))?;
        guard.begin_compaction(opts).map_err(flat_err)
    }

    /// Commits a completed off-lock Bonneville compaction output after verifying its generation.
    #[cfg(test)]
    pub(crate) fn commit_bonneville_compaction(
        &self,
        output: CompactionOutput,
    ) -> Result<CompactStats, ValidatorError> {
        let Some(flat_lock) = &self.flat else {
            return Err(ValidatorError::Database(
                "bonneville flat state not configured".into(),
            ));
        };
        let mut guard = flat_lock
            .lock()
            .map_err(|_| ValidatorError::Database("bonneville flat state lock poisoned".into()))?;
        guard.commit_compaction(output).map_err(flat_err)
    }

    fn is_hash_validated(&self, seq: u32, hash: &Hash256) -> bool {
        self.validated_seqs.contains(&seq) && self.seq_to_hash.get(&seq) == Some(hash)
    }

    /// Returns `true` if `seq` has been marked validated.
    #[must_use]
    pub fn is_seq_validated(&self, seq: u32) -> bool {
        self.validated_seqs.contains(&seq)
    }

    /// Returns `true` if `hash` is persisted or cached locally.
    #[must_use]
    pub fn has_ledger(&self, hash: &Hash256) -> bool {
        if self.snapshots_by_hash.contains_key(hash)
            || self.flat_tx_cache.contains_key(hash)
            || self.pending_persist.contains_key(hash)
            || self.pending_flat_persist.contains(hash)
        {
            return true;
        }
        self.store.contains(&hash.0).unwrap_or(false)
    }

    /// Returns the `LedgerSnapshot` for `hash` (loading from `NodeStore` on cache miss and
    /// deriving in-memory `accepted`/`validated` flags from `validated_seqs`/`seq_to_hash`).
    pub fn get_snapshot(
        &mut self,
        hash: &Hash256,
    ) -> Result<Option<LedgerSnapshot>, ValidatorError> {
        if let Some(seq) = self
            .snapshots_by_hash
            .get(hash)
            .map(|snap| snap.header.ledger_seq)
        {
            let validated = self.is_hash_validated(seq, hash);
            let snap = self.snapshots_by_hash.get_mut(hash).expect("checked");
            snap.header.accepted = true;
            snap.header.validated = validated;
            return Ok(Some(snap.clone()));
        }
        if let Some(mut snap) = self.pending_persist.get(hash).cloned() {
            snap.header.accepted = true;
            snap.header.validated = self.is_hash_validated(snap.header.ledger_seq, hash);
            return Ok(Some(snap));
        }
        let base_state = self
            .snapshots_by_hash
            .get(&self.lcl_hash)
            .or_else(|| self.snapshots_by_hash.get(&self.validated_hash))
            .or_else(|| {
                self.snapshots_by_hash
                    .values()
                    .max_by_key(|s| s.header.ledger_seq)
            })
            .map(|s| &s.state_map);
        let Some((mut snap, from_nodestore_disk)) = load_snapshot_preferring_flat(
            self.store.as_ref(),
            self.flat.as_deref(),
            &hash.0,
            base_state,
        )?
        else {
            return Ok(None);
        };
        if from_nodestore_disk {
            self.store_metrics
                .load_ledger_from_disk_total
                .fetch_add(1, Ordering::Relaxed);
        }
        snap.header.accepted = true;
        snap.header.validated = self.is_hash_validated(snap.header.ledger_seq, hash);
        // A ledger read back from the store is a private copy of its whole tree.
        // Only the LCL and the validated ledger are kept (and never under Bonneville
        // mode, where state lives in FlatState and caching a hydrated 20M-leaf SHAMap
        // would pin ~15 GiB in RAM and risk OOM).
        if self.flat.is_none() && (*hash == self.lcl_hash || *hash == self.validated_hash) {
            self.cache_snapshot(*hash, snap.clone());
        }
        Ok(Some(snap))
    }

    /// Returns the `LedgerSnapshot` for `hash` only if it is currently resident in RAM,
    /// without ever triggering a full-ledger disk reload (`load_ledger`).
    #[must_use]
    pub fn get_resident_snapshot(&self, hash: &Hash256) -> Option<LedgerSnapshot> {
        let mut snap = self
            .snapshots_by_hash
            .get(hash)
            .or_else(|| self.pending_persist.get(hash))?
            .clone();
        snap.header.accepted = true;
        snap.header.validated = self.is_hash_validated(snap.header.ledger_seq, hash);
        Some(snap)
    }

    /// Returns the header of a local ledger without loading its trees.
    #[must_use]
    pub fn get_header(&self, hash: &Hash256) -> Option<LedgerHeader> {
        let mut header = if let Some(snap) = self
            .snapshots_by_hash
            .get(hash)
            .or_else(|| self.pending_persist.get(hash))
        {
            snap.header.clone()
        } else if let Some((hdr, _)) = self.flat_tx_cache.get(hash) {
            hdr.clone()
        } else {
            let obj = self.store.fetch(&hash.0).ok().flatten()?;
            if obj.object_type != NodeObjectType::HotLedger {
                return None;
            }
            let header = LedgerHeader::decode_prefixed(&obj.data, false).ok()?;
            if header.hash != hash.0 {
                return None;
            }
            header
        };
        header.accepted = true;
        header.validated = self.is_hash_validated(header.ledger_seq, hash);
        Some(header)
    }

    /// Returns `true` if neither `TxLedgerStore`/`NodeStore` nor Bonneville contains any persisted state.
    #[must_use]
    pub fn is_store_empty(&self) -> bool {
        let flat_empty = self
            .flat
            .as_ref()
            .and_then(|f| f.lock().ok())
            .is_none_or(|g| g.latest_seq() == 0);
        let ns_empty = if let Some(txs) = &self.tx_store {
            txs.is_empty()
        } else if let Some(mem) = &self.memory_store {
            mem.len().unwrap_or(0) == 0
        } else {
            false
        };
        flat_empty && ns_empty
    }

    /// A lookup of stored tree nodes by hash, usable from another thread. A
    /// fetch asks it before it asks a peer.
    ///
    /// Checks Bonneville's concurrent [`NodeLookupHandle`] first (serving `MIN\0`/`MLN\0`
    /// state nodes directly without acquiring `Mutex<FlatState>` or touching `FileNodeStore`),
    /// then falls back to `NodeStore` for transaction tree nodes and historical state nodes.
    #[must_use]
    #[allow(clippy::type_complexity)]
    pub fn local_node_source(&self) -> Arc<dyn Fn(&[u8; 32]) -> Option<Vec<u8>> + Send + Sync> {
        let flat_lookup = self.flat_lookup.clone();
        let store = Arc::clone(&self.store);
        Arc::new(move |hash: &[u8; 32]| {
            if let Some(lookup) = &flat_lookup {
                if let Ok(Some(bytes)) = lookup.node_by_hash_prefixed(hash) {
                    return Some(bytes);
                }
            }
            let obj = store.fetch(hash).ok().flatten()?;
            matches!(
                obj.object_type,
                NodeObjectType::HotAccountNode
                    | NodeObjectType::HotTransactionNode
                    | NodeObjectType::HotUnknown
            )
            .then_some(obj.data)
        })
    }

    /// Returns an [`xrpl_shamap::ExternalBase`] predicate backed by Bonneville's
    /// current tip when acquiring a newer ledger (`target_seq > flat.latest_seq()`).
    ///
    /// This lets `SyncShard` prune all ~20M unchanged Mainnet subtrees in `O(1)`
    /// purely from Bonneville's in-RAM arena (zero disk I/O, zero `SHAMap` build),
    /// fetching only the ~200–2,000 changed nodes from peers in < 500 ms.
    #[must_use]
    pub fn external_state_base(&self, target_seq: u32) -> Option<xrpl_shamap::ExternalBase> {
        let flat_lock = self.flat.as_ref()?;
        let atomic_seq = self
            .store_metrics
            .bonneville_latest_seq
            .load(Ordering::Relaxed);
        let tip_seq = if atomic_seq > 0 {
            atomic_seq
        } else {
            flat_lock.try_lock().ok()?.latest_seq()
        };
        if tip_seq <= 1 || target_seq <= tip_seq {
            return None;
        }
        let flat = Arc::clone(flat_lock);
        Some(Arc::new(
            move |depth: u8, path: &[u8; 32], hash: &[u8; 32]| {
                flat.lock()
                    .ok()
                    .is_some_and(|g| g.slot_hash_at(tip_seq, depth, path) == Some(*hash))
            },
        ))
    }

    /// Hash and state tree of the resident ledger nearest to `seq`. No store read.
    ///
    /// A ledger being fetched shares almost all of its state with a nearby
    /// ledger, so the fetch asks peers only for what this tree lacks. The
    /// returned map shares the resident tree; holding it keeps that tree alive.
    #[must_use]
    pub fn resident_base_state(&self, seq: u32) -> Option<(Hash256, SHAMap)> {
        self.snapshots_by_hash
            .iter()
            .min_by_key(|(_, snap)| snap.header.ledger_seq.abs_diff(seq))
            .map(|(hash, snap)| (*hash, snap.state_map.clone()))
    }

    /// Returns a cloned handle to the underlying `NodeStore` for off-loop read tasks.
    #[must_use]
    pub fn node_store(&self) -> Arc<dyn NodeStore> {
        Arc::clone(&self.store)
    }

    /// Returns the canonical hash for `seq` without loading its trees.
    #[must_use]
    pub fn hash_for_seq(&self, seq: u32) -> Option<Hash256> {
        self.seq_to_hash.get(&seq).copied()
    }

    /// Returns the `LedgerSnapshot` for `seq`.
    pub fn get_snapshot_by_seq(
        &mut self,
        seq: u32,
    ) -> Result<Option<LedgerSnapshot>, ValidatorError> {
        // NodeStore also indexes fetched headers. Only expose ledgers selected by
        // consensus or linked to a validated chain through the canonical seq index.
        let Some(hash) = self.seq_to_hash.get(&seq).copied() else {
            return Ok(None);
        };
        self.get_snapshot(&hash)
    }

    /// Returns `(LedgerHeader, tx_map)` for `hash` without ever loading or hydrating
    /// the full `state_map` (critical under Bonneville mode where hydrating a 20M-leaf
    /// mainnet state SHAMap consumes ~15 GiB RAM and stalls the event loop).
    pub fn get_header_and_tx_map(
        &self,
        hash: &Hash256,
    ) -> Result<Option<(LedgerHeader, SHAMap)>, ValidatorError> {
        let mut pair = if let Some(snap) = self
            .snapshots_by_hash
            .get(hash)
            .or_else(|| self.pending_persist.get(hash))
        {
            (snap.header.clone(), snap.tx_map.clone())
        } else if let Some((hdr, tx_map)) = self.flat_tx_cache.get(hash) {
            (hdr.clone(), tx_map.clone())
        } else {
            let Some(loaded) = load_ledger_header_and_tx_map(self.store.as_ref(), &hash.0)? else {
                return Ok(None);
            };
            loaded
        };
        pair.0.accepted = true;
        pair.0.validated = self.is_hash_validated(pair.0.ledger_seq, hash);
        Ok(Some(pair))
    }

    /// Returns `(LedgerHeader, tx_map)` for `seq` without loading or hydrating `state_map`.
    pub fn get_header_and_tx_map_by_seq(
        &self,
        seq: u32,
    ) -> Result<Option<(LedgerHeader, SHAMap)>, ValidatorError> {
        let Some(hash) = self.seq_to_hash.get(&seq).copied() else {
            return Ok(None);
        };
        self.get_header_and_tx_map(&hash)
    }

    /// Returns the amendment [`Rules`] active inside `snap`'s `Keylet::amendments()` SLE.
    pub fn rules_for_snapshot(&self, snap: &LedgerSnapshot) -> Result<Rules, ValidatorError> {
        let Some(bytes) = snap
            .state_map
            .try_get(Keylet::amendments().key.as_bytes())?
        else {
            return Ok(Rules::from_ids(
                xrpl_tx_engine::amendments::retired_amendment_ids(),
            ));
        };
        let sle = xrpl_codec::deserialize(bytes)?;
        let mut ids = read_enabled_amendments(&sle);
        ids.extend(xrpl_tx_engine::amendments::retired_amendment_ids());
        Ok(Rules::from_ids(ids))
    }

    /// Reads active disabled validators; pending UNL changes are not effective yet.
    pub(crate) fn negative_unl(snap: &LedgerSnapshot) -> Result<HashSet<[u8; 20]>, ValidatorError> {
        let Some(raw) = snap
            .state_map
            .try_get(Keylet::negative_unl().key.as_bytes())?
        else {
            return Ok(HashSet::new());
        };
        Self::parse_negative_unl(raw)
    }

    /// Reads a single state leaf for `header` from resident RAM if cached, from
    /// Bonneville `FlatState` if retained, or via an `O(depth)` direct `NodeStore`
    /// traversal (`load_shamap_leaf`) otherwise.
    fn read_state_leaf(
        &self,
        header: &LedgerHeader,
        key: &Hash256,
    ) -> Result<Option<Vec<u8>>, ValidatorError> {
        let hash = header.hash256();
        if let Some(snap) = self
            .snapshots_by_hash
            .get(&hash)
            .or_else(|| self.pending_persist.get(&hash))
        {
            return Ok(snap
                .state_map
                .try_get(key.as_bytes())?
                .map(ToOwned::to_owned));
        }
        if let Some(flat_lock) = &self.flat {
            if let Ok(guard) = flat_lock.lock() {
                if guard.root_at(header.ledger_seq) == Some(header.account_hash) {
                    return guard
                        .get_at(header.ledger_seq, key.as_bytes())
                        .map_err(flat_err);
                }
            }
        }
        Ok(load_shamap_leaf(
            self.store.as_ref(),
            SHAMapKind::State,
            header.account_hash,
            key.as_bytes(),
        )?)
    }

    /// Reads the `NegativeUNL` ledger entry for `header` without loading the full state tree.
    pub(crate) fn negative_unl_for(
        &self,
        header: &LedgerHeader,
    ) -> Result<HashSet<[u8; 20]>, ValidatorError> {
        let key = Keylet::negative_unl().key;
        let Some(raw) = self.read_state_leaf(header, &key)? else {
            return Ok(HashSet::new());
        };
        Self::parse_negative_unl(&raw)
    }

    fn parse_negative_unl(raw: &[u8]) -> Result<HashSet<[u8; 20]>, ValidatorError> {
        let sle = xrpl_codec::deserialize(raw)?;
        Ok(sle
            .get_array(&sf::DISABLED_VALIDATORS)
            .into_iter()
            .flat_map(|arr| arr.iter())
            .filter_map(|(_, entry)| {
                let key =
                    xrpl_crypto::NodePublicKey::from_slice(entry.get_vl(&sf::PUBLIC_KEY)?).ok()?;
                Some(key.node_id())
            })
            .collect())
    }

    /// Returns the current LCL `LedgerSnapshot`.
    pub fn lcl_snapshot(&mut self) -> Result<LedgerSnapshot, ValidatorError> {
        let h = self.lcl_hash;
        self.get_snapshot(&h)?
            .ok_or_else(|| ValidatorError::Database("current LCL missing from store".to_owned()))
    }

    /// Returns the current validated `LedgerSnapshot`.
    pub fn validated_snapshot(&mut self) -> Result<LedgerSnapshot, ValidatorError> {
        let h = self.validated_hash;
        self.get_snapshot(&h)?.ok_or_else(|| {
            ValidatorError::Database("current validated ledger missing from store".to_owned())
        })
    }

    /// Returns the amendment [`Rules`] active inside `header`'s `Keylet::amendments()` SLE,
    /// reading directly from Bonneville or resident RAM without loading a full `SHAMap`.
    pub fn rules_for_header(&self, header: &LedgerHeader) -> Result<Rules, ValidatorError> {
        let Some(bytes) = self.read_state_leaf(header, &Keylet::amendments().key)? else {
            return Ok(Rules::from_ids(
                xrpl_tx_engine::amendments::retired_amendment_ids(),
            ));
        };
        let sle = xrpl_codec::deserialize(&bytes)?;
        let mut ids = read_enabled_amendments(&sle);
        ids.extend(xrpl_tx_engine::amendments::retired_amendment_ids());
        Ok(Rules::from_ids(ids))
    }

    /// Creates a new `OpenView` anchored on the current LCL.
    pub fn new_open_view(&mut self) -> Result<OpenView, ValidatorError> {
        if let Some(lcl_header) = self.get_header(&self.lcl_hash) {
            if let Some(backing) = self.flat_backing_for(&lcl_header) {
                let rules = self.rules_for_header(&lcl_header)?;
                return Ok(OpenView::new_open_backed(
                    &lcl_header,
                    backing,
                    rules,
                    self.fees,
                ));
            }
        }
        let lcl = self.lcl_snapshot()?;
        let rules = self.rules_for_snapshot(&lcl)?;
        Ok(OpenView::new_open(
            &lcl.header,
            &lcl.state_map,
            rules,
            self.fees,
        ))
    }

    /// Generates serialized `EnableAmendment` pseudo-transactions pre-consensus for a
    /// ledger following a flag ledger, from its parent's UNL validation votes.
    pub fn build_flag_amendment_pseudo_txs(
        &mut self,
        parent_header: &LedgerHeader,
        votes: &[Vec<Hash256>],
    ) -> Result<Vec<Vec<u8>>, ValidatorError> {
        let target_seq = parent_header.ledger_seq.saturating_add(1);
        if !is_flag_ledger(parent_header.ledger_seq) {
            return Ok(Vec::new());
        }
        let sle = self
            .read_state_leaf(parent_header, &Keylet::amendments().key)?
            .map(|raw| xrpl_codec::deserialize(&raw))
            .transpose()?;
        let enabled_set: BTreeSet<Hash256> = sle
            .as_ref()
            .map(read_enabled_amendments)
            .unwrap_or_default()
            .into_iter()
            .collect();
        let majorities_map: BTreeMap<Hash256, u32> = sle
            .as_ref()
            .map(read_majorities)
            .unwrap_or_default()
            .into_iter()
            .collect();

        let actions = self.amendment_table.do_unl_voting(
            parent_header.close_time,
            &enabled_set,
            &majorities_map,
            votes,
        );
        let mut out = Vec::with_capacity(actions.len());
        for act in actions {
            let tx = build_enable_amendment_pseudo_tx(act.amendment, target_seq, act.flags)?;
            out.push(xrpl_codec::serialize(&tx)?);
        }
        Ok(out)
    }

    /// Syncs `amendment_table` and `fees` from `header`'s state tree using resident RAM if
    /// cached, Bonneville `FlatState` if retained, or `O(depth)` direct `NodeStore` leaf
    /// lookups (`load_shamap_leaf`) otherwise.
    fn sync_amendments_and_fees_for(
        &mut self,
        header: &LedgerHeader,
    ) -> Result<(), ValidatorError> {
        let amend_key = Keylet::amendments().key;
        let fees_key = Keylet::fees().key;

        let amend_bytes = self.read_state_leaf(header, &amend_key)?;
        let fees_bytes = self.read_state_leaf(header, &fees_key)?;

        if let Some(raw) = amend_bytes {
            let sle = xrpl_codec::deserialize(&raw)?;
            self.amendment_table.sync_from_sle(&sle);
        }
        if let Some(raw) = fees_bytes {
            let sle = xrpl_codec::deserialize(&raw)?;
            if let Ok(parsed_fees) = FeeSettings::from_sle(&sle) {
                self.fees = parsed_fees;
            }
        }
        Ok(())
    }

    /// Marks `ledger_hash` (and its verified ancestor chain) as validated.
    pub fn mark_validated(
        &mut self,
        ledger_hash: Hash256,
        ledger_seq: u32,
    ) -> Result<(), ValidatorError> {
        if let Some((path, seq, hash)) = self.mark_validated_inner(ledger_hash, ledger_seq)? {
            write_validated_tip(&path, seq, hash)?;
        }
        Ok(())
    }

    /// Like [`Self::mark_validated`], but returns any `validated.dat` write to perform off-loop
    /// so `fsync`/`F_FULLFSYNC` never stalls the consensus event loop.
    pub fn mark_validated_deferred_io(
        &mut self,
        ledger_hash: Hash256,
        ledger_seq: u32,
    ) -> Result<Option<(PathBuf, u32, Hash256)>, ValidatorError> {
        self.mark_validated_inner(ledger_hash, ledger_seq)
    }

    fn mark_validated_inner(
        &mut self,
        ledger_hash: Hash256,
        ledger_seq: u32,
    ) -> Result<Option<(PathBuf, u32, Hash256)>, ValidatorError> {
        let mut pending_write = None;
        let unacquired = || {
            ValidatorError::Database(format!(
                "cannot mark unacquired ledger {ledger_seq} ({ledger_hash}) as validated"
            ))
        };
        let Some(tip_header) = self.get_header(&ledger_hash) else {
            return Err(unacquired());
        };
        if tip_header.ledger_seq != ledger_seq {
            return Err(ValidatorError::Database(format!(
                "validated ledger seq mismatch for {ledger_hash}: expected {ledger_seq}, found {}",
                tip_header.ledger_seq
            )));
        }

        if self.validated_seqs.contains(&ledger_seq)
            && self.seq_to_hash.get(&ledger_seq) != Some(&ledger_hash)
        {
            return Err(ValidatorError::Database(format!(
                "cannot replace validated ledger {ledger_seq} with {ledger_hash}"
            )));
        }
        let is_new_tip = ledger_seq >= self.validated_seq;
        if is_new_tip {
            let changed = ledger_seq != self.validated_seq || ledger_hash != self.validated_hash;
            if changed {
                if self.pending_persist.contains_key(&ledger_hash)
                    || self.pending_flat_persist.contains(&ledger_hash)
                {
                    // Wait until the off-loop writer persists this closed ledger to NodeStore
                    // before updating validated.dat on disk (crash-safety invariant).
                    self.deferred_validated_tip = Some((ledger_seq, ledger_hash));
                } else {
                    if let Some(path) = &self.validated_meta_path {
                        pending_write = Some((path.clone(), ledger_seq, ledger_hash));
                    }
                    self.durable_validated_seq = ledger_seq;
                    self.durable_validated_hash = ledger_hash;
                    self.deferred_validated_tip = None;
                }
                self.validated_seq = ledger_seq;
                self.validated_hash = ledger_hash;
            }
        }

        self.seq_to_hash.insert(ledger_seq, ledger_hash);
        self.validated_seqs.insert(ledger_seq);
        if let Some(snap) = self.snapshots_by_hash.get_mut(&ledger_hash) {
            snap.header.accepted = true;
            snap.header.validated = true;
        }
        if let Some((hdr, _)) = self.flat_tx_cache.get_mut(&ledger_hash) {
            hdr.accepted = true;
            hdr.validated = true;
        }

        if ledger_hash == self.lcl_hash || ledger_seq > self.lcl_seq {
            self.lcl_hash = ledger_hash;
            self.lcl_seq = ledger_seq;
        }

        let mut cur_seq = ledger_seq;
        let mut cur_hash = Hash256(tip_header.parent_hash);
        while cur_seq > 1 && cur_hash.0 != [0u8; 32] {
            let expected_seq = cur_seq - 1;
            if self.validated_seqs.contains(&expected_seq) {
                break;
            }
            let (hdr_seq, parent_hash) =
                if let Some(snap) = self.snapshots_by_hash.get_mut(&cur_hash) {
                    if snap.header.ledger_seq != expected_seq {
                        break;
                    }
                    snap.header.accepted = true;
                    snap.header.validated = true;
                    (snap.header.ledger_seq, snap.header.parent_hash)
                } else if let Some((hdr, _)) = self.flat_tx_cache.get_mut(&cur_hash) {
                    if hdr.ledger_seq != expected_seq {
                        break;
                    }
                    hdr.accepted = true;
                    hdr.validated = true;
                    (hdr.ledger_seq, hdr.parent_hash)
                } else if let Some(snap) = self.pending_persist.get_mut(&cur_hash) {
                    if snap.header.ledger_seq != expected_seq {
                        break;
                    }
                    snap.header.accepted = true;
                    snap.header.validated = true;
                    (snap.header.ledger_seq, snap.header.parent_hash)
                } else {
                    let Some(obj) = self.store.fetch(&cur_hash.0)? else {
                        break;
                    };
                    if obj.object_type != NodeObjectType::HotLedger {
                        break;
                    }
                    let hdr = LedgerHeader::decode_prefixed(&obj.data, false)?;
                    if hdr.hash != cur_hash.0 || hdr.ledger_seq != expected_seq {
                        break;
                    }
                    (hdr.ledger_seq, hdr.parent_hash)
                };

            self.seq_to_hash.insert(hdr_seq, cur_hash);
            self.validated_seqs.insert(hdr_seq);
            cur_seq = hdr_seq;
            cur_hash = Hash256(parent_hash);
        }

        if is_new_tip {
            self.sync_amendments_and_fees_for(&tip_header)?;
        }
        Ok(pending_write)
    }

    /// Commits an operator-pinned, fully acquired initial checkpoint. This path
    /// cannot alter an initialized store or switch an existing validated ledger.
    pub(crate) fn anchor_bootstrap(
        &mut self,
        hash: Hash256,
        seq: u32,
    ) -> Result<LedgerSnapshot, ValidatorError> {
        if self.lcl_seq != 0 || self.validated_seq != 0 || seq == 0 {
            return Err(ValidatorError::Database(
                "bootstrap requires an empty ledger chain".into(),
            ));
        }
        self.store.sync()?;
        self.mark_validated(hash, seq)?;
        self.lcl_snapshot()
    }

    /// Persists an externally acquired closed ledger snapshot (`TMGetLedger`/`TMLedgerData`).
    pub fn store_acquired_ledger(
        &mut self,
        header: LedgerHeader,
        state_map: SHAMap,
        tx_map: SHAMap,
    ) -> Result<(), ValidatorError> {
        self.store_acquired_ledger_with_base(header, state_map, tx_map, None)
    }

    /// Persists an acquired ledger whose state tree shares nodes with `base`.
    ///
    /// `base` is the state tree of a resident ledger, which is already in the
    /// store, so only the nodes it lacks are written. Both trees must be
    /// complete and hash to the header; the store refuses them otherwise, and
    /// nothing about this ledger is recorded or cached unless the write succeeded.
    ///
    /// A ledger ahead of the LCL keeps the trees it arrived with: they move into
    /// the cache, they are not read back. One at or behind the LCL is history
    /// and is left in the store.
    pub fn store_acquired_ledger_with_base(
        &mut self,
        header: LedgerHeader,
        state_map: SHAMap,
        tx_map: SHAMap,
        base: Option<&SHAMap>,
    ) -> Result<(), ValidatorError> {
        let prepared = self.prepare_acquired_store(header, state_map, tx_map, base.cloned())?;
        let persisted = prepared.persist()?;
        self.finalize_acquired_store(persisted)
    }

    /// Prepares an acquired ledger for off-loop persistence.
    pub(crate) fn prepare_acquired_store(
        &mut self,
        mut header: LedgerHeader,
        mut state_map: SHAMap,
        mut tx_map: SHAMap,
        base: Option<SHAMap>,
    ) -> Result<PreparedLedgerStore, ValidatorError> {
        state_map.set_immutable();
        tx_map.set_immutable();
        let hash = header.hash256();
        let seq = header.ledger_seq;
        let already_validated = self.is_hash_validated(seq, &hash);

        header.accepted = true;
        header.validated = already_validated;

        let already_stored = self.snapshots_by_hash.contains_key(&hash)
            || self.flat_tx_cache.contains_key(&hash)
            || self.pending_persist.contains_key(&hash)
            || self.pending_flat_persist.contains(&hash)
            || self.store.contains(&hash.0)?;
        let needs_write = !already_validated && !already_stored;
        let flat_parent = if needs_write {
            self.flat_parent_state(&header, base.as_ref())
        } else {
            None
        };

        Ok(PreparedLedgerStore {
            kind: StoreJobKind::Acquired,
            store: Arc::clone(&self.store),
            flat: self.flat.as_ref().map(Arc::clone),
            metrics: Arc::clone(&self.store_metrics),
            header,
            state_map: Some(state_map),
            tx_map,
            base,
            flat_parent,
            needs_write,
            already_validated,
            allow_replace_latest: !self.validated_seqs.contains(&seq),
        })
    }

    /// Marks a locally closed ledger as persisted by `ledger-writer`, releasing its
    /// `pending_persist` pin and flushing any deferred `validated.dat` update.
    pub(crate) fn mark_closed_persisted(&mut self, hash: Hash256) -> Result<(), ValidatorError> {
        self.pending_persist.remove(&hash);
        self.pending_flat_persist.remove(&hash);
        if let Some((seq, tip_hash)) = self.deferred_validated_tip {
            if !self.pending_persist.contains_key(&tip_hash)
                && !self.pending_flat_persist.contains(&tip_hash)
            {
                if let Some(path) = &self.validated_meta_path {
                    write_validated_tip(path, seq, tip_hash)?;
                }
                self.durable_validated_seq = seq;
                self.durable_validated_hash = tip_hash;
                self.deferred_validated_tip = None;
            }
        }
        Ok(())
    }

    /// Finalizes an off-loop persisted ledger in memory (snapshot cache + ancestor validation link).
    pub(crate) fn finalize_acquired_store(
        &mut self,
        persisted: PersistedLedger,
    ) -> Result<(), ValidatorError> {
        let PersistedLedger {
            hash,
            header,
            state_map,
            tx_map,
            flat_retained,
            already_validated,
        } = persisted;
        let seq = header.ledger_seq;

        // If Bonneville now owns this ledger's state, cache only the lightweight
        // `(header, tx_map)` and drop the 20M-node `SHAMap` so Mainnet RAM stays at
        // ~3-4 GiB instead of ~14.5 GiB.
        if flat_retained {
            if seq >= self.lcl_seq.saturating_sub(ACQUIRED_TIP_CACHE_WINDOW) {
                self.cache_flat_tx(hash, header, tx_map);
            }
            if state_map.is_some() {
                drop(state_map);
                trim_allocator();
            }
        } else if seq >= self.lcl_seq.saturating_sub(ACQUIRED_TIP_CACHE_WINDOW)
            && !self.snapshots_by_hash.contains_key(&hash)
        {
            if let Some(state_map) = state_map {
                let snap = LedgerSnapshot {
                    header,
                    state_map,
                    tx_map,
                };
                self.cache_snapshot(hash, snap);
            }
        }

        // If a child ledger (seq + 1) is already validated and links to `hash`, mark this
        // backfilled ancestor chain validated as well. Headers answer this; no tree is read.
        if !already_validated {
            let child_seq = seq.saturating_add(1);
            let child_links = self.validated_seqs.contains(&child_seq)
                && self
                    .seq_to_hash
                    .get(&child_seq)
                    .and_then(|child_hash| self.get_header(child_hash))
                    .is_some_and(|child| child.parent_hash == hash.0);
            if child_links {
                self.mark_validated(hash, seq)?;
            }
        }
        Ok(())
    }

    /// Returns a resident state tree matching Bonneville's current tip without disk I/O.
    /// If the parent is not resident, `PreparedLedgerStore::persist` loads it off-loop.
    fn flat_parent_state(
        &mut self,
        header: &LedgerHeader,
        base: Option<&SHAMap>,
    ) -> Option<SHAMap> {
        let (latest, flat_root) = {
            let flat = self.flat.as_ref()?.lock().ok()?;
            (flat.latest_seq(), flat.root_hash())
        };
        if latest != 0 && header.ledger_seq <= latest {
            return None;
        }
        if latest == 0 {
            return None;
        }
        let parent_hash = Hash256(header.parent_hash);
        if let Some(snap) = self
            .snapshots_by_hash
            .get(&parent_hash)
            .or_else(|| self.pending_persist.get(&parent_hash))
            .filter(|s| s.state_map.root_hash() == flat_root)
        {
            return Some(snap.state_map.clone());
        }
        if let Some(base) = base.filter(|b| b.root_hash() == flat_root) {
            return Some(base.clone());
        }
        self.snapshots_by_hash
            .values()
            .chain(self.pending_persist.values())
            .find(|s| s.state_map.root_hash() == flat_root)
            .map(|s| s.state_map.clone())
    }

    /// Switches LCL to an already-acquired preferred ledger (`SwitchedLedger`).
    pub fn switch_lcl(&mut self, hash: Hash256, seq: u32) {
        if self.validated_seqs.contains(&seq) && self.seq_to_hash.get(&seq) != Some(&hash) {
            tracing::warn!(
                %hash,
                seq,
                "refusing switch_lcl onto conflicting branch at already-validated seq"
            );
            return;
        }
        self.lcl_hash = hash;
        self.lcl_seq = seq;
        self.seq_to_hash
            .retain(|&s, _| s <= seq || self.validated_seqs.contains(&s));
        if !self.validated_seqs.contains(&seq) {
            self.seq_to_hash.insert(seq, hash);
        }
        if let Some(header) = self.get_header(&hash) {
            if let Err(err) = self.sync_amendments_and_fees_for(&header) {
                tracing::warn!(
                    %hash,
                    seq,
                    %err,
                    "switch_lcl failed to sync amendments/fees for new LCL"
                );
            }
        }
    }

    /// Caches a candidate `TxSet` for serving `TMGetLedger(LiTsCandidate)` and indexes its
    /// subtrees into the `O(1)` content-addressed node cache for local grafting.
    pub fn insert_tx_set(&mut self, tx_set: TxSet) {
        let id = tx_set.id();
        self.tx_set_node_cache.index_map(tx_set.shamap());
        if self.tx_sets_cache.contains_key(&id) {
            return;
        }
        while self.tx_sets_cache.len() >= MAX_TX_SET_CACHE {
            let Some(evict_key) = self.tx_sets_order.pop_front() else {
                break;
            };
            self.tx_sets_cache.remove(&evict_key);
        }
        self.tx_sets_cache.insert(id, tx_set);
        self.tx_sets_order.push_back(id);
    }

    /// Looks up a cached candidate `TxSet`.
    #[must_use]
    pub fn get_tx_set_cached(&self, hash: &Hash256) -> Option<TxSet> {
        self.tx_sets_cache.get(hash).cloned()
    }

    /// Grafts matching subtrees from our `O(1)` content-addressed `TxSet` node cache
    /// (indexed from our open-ledger `TxSet` and recently acquired candidate sets) into a
    /// syncing candidate `TxSet` `SHAMap` so we only fetch missing transactions.
    pub fn graft_tx_set(&self, target: &mut SHAMap) -> usize {
        target.graft_from_cache(&self.tx_set_node_cache)
    }

    /// Returns the `(first_seq, last_seq)` bounds of validated ledgers.
    #[must_use]
    pub fn validated_seq_bounds(&self) -> (u32, u32) {
        match (
            self.validated_seqs.iter().next().copied(),
            self.validated_seqs.iter().next_back().copied(),
        ) {
            (Some(lo), Some(hi)) => (lo, hi),
            _ => (0, 0),
        }
    }

    /// Formats `complete_ledgers` in `rippled` range notation (`"1"`, `"1-7"`, `"1-3,5-7"`).
    #[must_use]
    pub fn complete_ledgers(&self) -> String {
        if self.validated_seqs.is_empty() {
            return "empty".to_owned();
        }
        let mut ranges = Vec::new();
        let mut iter = self.validated_seqs.iter().copied();
        let mut start = iter.next().expect("non-empty");
        let mut prev = start;

        for seq in iter {
            if seq == prev + 1 {
                prev = seq;
            } else {
                ranges.push(format_seq_range(start, prev));
                start = seq;
                prev = seq;
            }
        }
        ranges.push(format_seq_range(start, prev));
        ranges.join(",")
    }

    /// Returns the number of disjoint gaps in `complete_ledgers` (`0` when contiguous or empty).
    #[must_use]
    pub fn complete_ledgers_gaps(&self) -> usize {
        if self.validated_seqs.len() <= 1 {
            return 0;
        }
        let mut gaps = 0usize;
        let mut iter = self.validated_seqs.iter().copied();
        let mut prev = iter.next().expect("non-empty");
        for seq in iter {
            if seq != prev.saturating_add(1) {
                gaps += 1;
            }
            prev = seq;
        }
        gaps
    }

    /// Wall-clock milliseconds for the most recent off-loop ledger persistence.
    #[must_use]
    pub fn last_store_persist_ms(&self) -> u64 {
        self.store_metrics
            .last_store_persist_ms
            .load(Ordering::Relaxed)
    }

    /// Flushes `FileNodeStore` and validated-tip metadata cleanly on node shutdown.
    pub fn sync_on_shutdown(&self) -> Result<(), ValidatorError> {
        self.store.sync()?;
        if let Some(flat_lock) = &self.flat {
            if let Ok(flat) = flat_lock.lock() {
                flat.sync().map_err(flat_err)?;
            }
        }
        self.try_persist_validated_tip()?;
        Ok(())
    }

    /// Returns NodeStore backend, object count, LRU cache stats, Bonneville stats, and disk footprint.
    #[must_use]
    pub fn nodestore_stats(&self) -> NodeStoreTelemetry {
        let load_ledger_from_disk_total = self
            .store_metrics
            .load_ledger_from_disk_total
            .load(Ordering::Relaxed);
        let bonneville_latest_seq = self
            .store_metrics
            .bonneville_latest_seq
            .load(Ordering::Relaxed);
        let bonneville_last_apply_ms = self
            .store_metrics
            .bonneville_last_apply_ms
            .load(Ordering::Relaxed);
        let bonneville_last_diff_entries = self
            .store_metrics
            .bonneville_last_diff_entries
            .load(Ordering::Relaxed);
        let close_last_preverify_ms = self
            .store_metrics
            .close_last_preverify_ms
            .load(Ordering::Relaxed);
        let close_last_tx_exec_ms = self
            .store_metrics
            .close_last_tx_exec_ms
            .load(Ordering::Relaxed);
        let close_last_encode_ms = self
            .store_metrics
            .close_last_encode_ms
            .load(Ordering::Relaxed);

        if let Some(tx_store) = &self.tx_store {
            let dir = tx_store.dir();
            let (
                bonn_objects,
                bonn_disk_bytes,
                cache_hits,
                cache_misses,
                cache_len,
                cache_capacity,
            ) = self
                .flat
                .as_ref()
                .and_then(|f| f.try_lock().ok())
                .map(|g| {
                    let s = g.stats();
                    let (hits, misses, len, cap) = g.cache_stats();
                    (s.objects as usize, s.disk_bytes, hits, misses, len, cap)
                })
                .unwrap_or((0, 0, 0, 0, self.flat_tx_cache.len(), MAX_FLAT_TX_CACHE));
            let cache_total = cache_hits.saturating_add(cache_misses);
            let cache_hit_ratio = if cache_total == 0 {
                1.0
            } else {
                cache_hits as f64 / cache_total as f64
            };
            let tx_log_bytes = tx_store.log_bytes();
            NodeStoreTelemetry {
                backend: "Bonneville".to_owned(),
                path: Some(dir.display().to_string()),
                object_count: bonn_objects.max(tx_store.len()),
                cache_hits,
                cache_misses,
                cache_hit_ratio,
                cache_len,
                cache_capacity,
                log_bytes: bonn_disk_bytes,
                idx_bytes: tx_log_bytes,
                in_memory_snapshots: self.snapshots_by_hash.len(),
                cached_tx_sets: self.tx_sets_cache.len(),
                load_ledger_from_disk_total,
                bonneville_latest_seq,
                bonneville_last_apply_ms,
                bonneville_last_diff_entries,
                close_last_preverify_ms,
                close_last_tx_exec_ms,
                close_last_encode_ms,
            }
        } else if let Some(mem_store) = &self.memory_store {
            NodeStoreTelemetry {
                backend: "MemoryNodeStore".to_owned(),
                path: None,
                object_count: mem_store.len().unwrap_or(0),
                cache_hits: 0,
                cache_misses: 0,
                cache_hit_ratio: 0.0,
                cache_len: 0,
                cache_capacity: 0,
                log_bytes: 0,
                idx_bytes: 0,
                in_memory_snapshots: self.snapshots_by_hash.len(),
                cached_tx_sets: self.tx_sets_cache.len(),
                load_ledger_from_disk_total,
                bonneville_latest_seq,
                bonneville_last_apply_ms,
                bonneville_last_diff_entries,
                close_last_preverify_ms,
                close_last_tx_exec_ms,
                close_last_encode_ms,
            }
        } else {
            NodeStoreTelemetry {
                backend: "UnknownNodeStore".to_owned(),
                path: None,
                object_count: 0,
                cache_hits: 0,
                cache_misses: 0,
                cache_hit_ratio: 0.0,
                cache_len: 0,
                cache_capacity: 0,
                log_bytes: 0,
                idx_bytes: 0,
                in_memory_snapshots: self.snapshots_by_hash.len(),
                cached_tx_sets: self.tx_sets_cache.len(),
                load_ledger_from_disk_total,
                bonneville_latest_seq,
                bonneville_last_apply_ms,
                bonneville_last_diff_entries,
                close_last_preverify_ms,
                close_last_tx_exec_ms,
                close_last_encode_ms,
            }
        }
    }

    /// Returns `(preverify_ms, tx_exec_ms, encode_ms, bonneville_apply_ms)` from the
    /// most recent ledger close.
    #[must_use]
    pub fn last_close_phase_ms(&self) -> (u64, u64, u64, u64) {
        (
            self.store_metrics
                .close_last_preverify_ms
                .load(Ordering::Relaxed),
            self.store_metrics
                .close_last_tx_exec_ms
                .load(Ordering::Relaxed),
            self.store_metrics
                .close_last_encode_ms
                .load(Ordering::Relaxed),
            self.store_metrics
                .bonneville_last_apply_ms
                .load(Ordering::Relaxed),
        )
    }

    /// Computes drops burned in `header`'s ledger close relative to its parent ledger.
    pub fn last_burned_drops(&mut self, header: &LedgerHeader) -> u64 {
        if header.ledger_seq <= 1 || header.parent_hash == [0u8; 32] {
            return 0;
        }
        let parent_hash = Hash256(header.parent_hash);
        self.get_header(&parent_hash)
            .map_or(0, |parent| parent.drops.saturating_sub(header.drops))
    }

    /// Returns the number of live state leaves in Bonneville `FlatState` (`0` if unavailable).
    #[must_use]
    pub fn flat_live_leaf_count(&self) -> usize {
        self.flat
            .as_ref()
            .and_then(|f| f.lock().ok())
            .map_or(0, |g| g.live_leaf_count())
    }

    /// Returns up to `limit` recent closed ledgers (newest first) with SHAMap leaf counts
    /// and per-ledger burned drops.
    pub fn recent_ledger_history(&mut self, limit: usize) -> Vec<LedgerHistoryEntry> {
        let flat_leaves = self.flat_live_leaf_count();
        let seqs: Vec<u32> = self.seq_to_hash.keys().rev().take(limit).copied().collect();
        let mut history = Vec::with_capacity(seqs.len());
        for seq in seqs {
            let Some(hash) = self.seq_to_hash.get(&seq).copied() else {
                continue;
            };
            let Some(header) = self.get_header(&hash) else {
                continue;
            };
            // Avoid O(N) full-tree `SHAMap::len()` walks over 20M-entry Mainnet state
            // maps inside the 500ms telemetry tick (`tx_map` is tiny and safe to count).
            let (mut state_leaf_count, tx_leaf_count) = self
                .snapshots_by_hash
                .get(&hash)
                .map(|snap| (0, snap.tx_map.len()))
                .or_else(|| self.flat_tx_cache.get(&hash).map(|(_, tx)| (0, tx.len())))
                .unwrap_or((0, 0));
            if state_leaf_count == 0 {
                state_leaf_count = flat_leaves;
            }
            let burned_drops = self.last_burned_drops(&header);
            history.push(LedgerHistoryEntry {
                ledger_seq: header.ledger_seq,
                ledger_hash: hex::encode_upper(header.hash),
                parent_hash: hex::encode_upper(header.parent_hash),
                account_hash: hex::encode_upper(header.account_hash),
                tx_hash: hex::encode_upper(header.tx_hash),
                total_drops: header.drops,
                burned_drops,
                close_time: header.close_time,
                close_time_resolution: header.close_time_resolution,
                close_flags: header.close_flags,
                close_agreed: header.close_agree(),
                validated: header.validated,
                state_leaf_count,
                tx_leaf_count,
            });
        }
        history
    }

    /// Writes the validated tip only when that ledger is actually in the store.
    ///
    /// An uninitialized bootstrap keeps seq 0 and the zero hash in memory. Writing
    /// that sentinel makes the next open refuse the directory.
    fn try_persist_validated_tip(&self) -> Result<(), ValidatorError> {
        if self.validated_seq == 0 || self.validated_hash.is_zero() {
            return Ok(());
        }
        if self.store.fetch(&self.validated_hash.0)?.is_none() {
            return Ok(());
        }
        if let Some(path) = &self.validated_meta_path {
            write_validated_tip(path, self.validated_seq, self.validated_hash)?;
        }
        Ok(())
    }
}

/// Extracts Bonneville `RecordCache` keys to prefetch in parallel before Pass 1 execution.
///
/// Covers singleton ledger metadata (`FeeSettings`, `Amendments`, short `LedgerHashes` skip list),
/// sender/destination `AccountRoot`s, optional `SignerList`/`Ticket`/`Offer` entries, IOU issuer
/// `AccountRoot`s and `RippleState` trustlines (`Amount`, `Amount2`, `SendMax`, `TakerPays`,
/// `TakerGets`, `LimitAmount`), `OwnerDir` roots for `OfferCreate`/`TrustSet`, and `AMM` pool
/// entries (`Asset`, `Asset2`).
fn collect_block_stm_prefetch_keys<'a, I>(tx_objs: I) -> Vec<[u8; 32]>
where
    I: IntoIterator<Item = &'a STObject>,
{
    let mut keys: Vec<[u8; 32]> = Vec::new();
    keys.push(Keylet::fees().key.0);
    keys.push(Keylet::amendments().key.0);
    keys.push(Keylet::skip_list().key.0);

    for tx_obj in tx_objs {
        extract_tx_prefetch_keys(tx_obj, &mut keys);
    }

    keys.sort_unstable();
    keys.dedup();
    keys
}

fn extract_tx_prefetch_keys(tx_obj: &STObject, keys: &mut Vec<[u8; 32]>) {
    let acct = tx_obj.get_account(&sf::ACCOUNT);
    let dest = tx_obj.get_account(&sf::DESTINATION);

    if let Some(a) = acct {
        keys.push(Keylet::account(&a).key.0);
        if tx_obj.get(&sf::SIGNERS).is_some() {
            keys.push(Keylet::signers(&a).key.0);
        }
        if let Some(ticket_seq) = tx_obj.get_u32(&sf::TICKET_SEQUENCE) {
            keys.push(Keylet::ticket(&a, ticket_seq).key.0);
        }
        if let Some(offer_seq) = tx_obj.get_u32(&sf::OFFER_SEQUENCE) {
            keys.push(Keylet::offer(&a, offer_seq).key.0);
        }
    }
    if let Some(d) = dest {
        keys.push(Keylet::account(&d).key.0);
    }

    let push_iou_keys = |keys: &mut Vec<[u8; 32]>,
                         currency: &xrpl_codec::Currency,
                         issuer: &AccountId,
                         acct: Option<AccountId>,
                         dest: Option<AccountId>| {
        keys.push(Keylet::account(issuer).key.0);
        if let Some(a) = acct {
            if &a != issuer {
                keys.push(Keylet::ripple_state(&a, issuer, currency).key.0);
            }
        }
        if let Some(d) = dest {
            if &d != issuer {
                keys.push(Keylet::ripple_state(&d, issuer, currency).key.0);
            }
        }
    };

    let push_amount_iou = |keys: &mut Vec<[u8; 32]>, field: &xrpl_codec::SField| {
        if let Some(xrpl_codec::STAmount::Iou {
            currency, issuer, ..
        }) = tx_obj.get_amount(field)
        {
            push_iou_keys(keys, &currency, &issuer, acct, dest);
        }
    };

    let tx_type = tx_obj
        .get_u16(&sf::TRANSACTION_TYPE)
        .and_then(TransactionType::from_u16);

    match tx_type {
        Some(TransactionType::Payment) => {
            push_amount_iou(keys, &sf::AMOUNT);
            push_amount_iou(keys, &sf::SEND_MAX);
        }
        Some(TransactionType::OfferCreate) => {
            if let Some(a) = acct {
                keys.push(Keylet::owner_dir(&a).key.0);
            }
            push_amount_iou(keys, &sf::TAKER_PAYS);
            push_amount_iou(keys, &sf::TAKER_GETS);
        }
        Some(TransactionType::TrustSet) => {
            if let Some(a) = acct {
                keys.push(Keylet::owner_dir(&a).key.0);
            }
            push_amount_iou(keys, &sf::LIMIT_AMOUNT);
        }
        Some(
            TransactionType::AMMDeposit
            | TransactionType::AMMWithdraw
            | TransactionType::AMMCreate
            | TransactionType::AMMVote
            | TransactionType::AMMBid
            | TransactionType::AMMDelete
            | TransactionType::AMMClawback,
        ) => {
            push_amount_iou(keys, &sf::AMOUNT);
            push_amount_iou(keys, &sf::AMOUNT2);
            if let (Some(asset1), Some(asset2)) =
                (tx_obj.get_issue(&sf::ASSET), tx_obj.get_issue(&sf::ASSET2))
            {
                keys.push(Keylet::amm(&asset1, &asset2).key.0);
                for asset in [&asset1, &asset2] {
                    if let xrpl_codec::Issue::Iou { currency, issuer } = asset {
                        push_iou_keys(keys, currency, issuer, acct, None);
                    }
                }
            }
        }
        _ => {}
    }
}

/// Off-loop ledger close job prepared on the consensus event loop and executed on a
/// blocking worker thread so transaction execution, Merkle root hashing, and Bonneville
/// flat-state application never stall the main `NodeRuntime` event loop.
pub(crate) struct CloseLedgerJob {
    req: CloseLedgerRequest,
    view: OpenView,
    parent_snap: Option<LedgerSnapshot>,
    flat_snap: Option<Arc<StateSnapshot>>,
    flat: Option<Arc<Mutex<FlatState>>>,
    store_metrics: Arc<StorageMetrics>,
    amendment_table: AmendmentTable,
    network_id: Option<u32>,
    allow_parallel: bool,
}

/// Finished off-loop ledger execution ready to be committed into [`LedgerManager`]
/// on the consensus event loop (<1ms).
pub(crate) struct ExecutedLedgerClose {
    header: LedgerHeader,
    tx_map: SHAMap,
    /// `Some((state_map, parent_state_map))` on the SHAMap path; `None` on the Bonneville path.
    shamap_state: Option<(SHAMap, SHAMap)>,
    new_fees: FeeSettings,
    applied_txs: Vec<Hash256>,
    failed_txs: Vec<Hash256>,
    retried_txs: Vec<Hash256>,
    validation_amendments: Vec<Hash256>,
}

impl CloseLedgerJob {
    /// Runs Phase 1 (off-loop): executes consensus transactions, computes the new account
    /// state root (and applies Bonneville flat-state changes when Bonneville-backed), and
    /// returns the original [`CloseLedgerRequest`] alongside the finished close result.
    pub(crate) fn execute(
        self,
    ) -> (
        CloseLedgerRequest,
        Result<ExecutedLedgerClose, ConsensusError>,
    ) {
        let Self {
            req,
            mut view,
            parent_snap: parent_snap_opt,
            flat_snap: flat_snap_opt,
            flat,
            store_metrics,
            amendment_table,
            network_id,
            allow_parallel,
        } = self;

        let res = (|| -> Result<ExecutedLedgerClose, ConsensusError> {
            const LEDGER_TOTAL_PASSES: usize = 3;
            const LEDGER_RETRY_PASSES: usize = 1;
            const PARALLEL_PREVERIFY_THRESHOLD: usize = 8;
            const PARALLEL_BLOCK_STM_THRESHOLD: usize = 12;
            const BLOCK_STM_WINDOW_SIZE: usize = 64;
            const BLOCK_STM_MAX_WAVES: usize = 4;

            update_skip_list(&mut view, &req.parent_header)
                .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;

            // rippled `buildLedger`: a flag ledger first folds the pending
            // `ValidatorToDisable` / `ValidatorToReEnable` into the Negative UNL.
            if is_flag_ledger(view.seq()) {
                update_negative_unl(&mut view)
                    .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;
            }

            let mut engine = TransactionEngine::new();
            if let Some(nid) = network_id {
                engine = engine.with_network_id(nid);
            }

            // Pre-decode and pre-verify stateless cryptographic signatures in parallel for
            // non-trivial ledgers (>= 16 txs). Any tx that fails pre-verification keeps
            // `sig_preverified = false` so `engine.apply` preserves exact `preflight0/1/2`
            // error precedence bit-for-bit.
            struct PreparedTx<'a> {
                tx_id: Hash256,
                raw_tx: &'a [u8],
                tx_obj: std::borrow::Cow<'a, STObject>,
                sig_preverified: bool,
            }

            struct SpeculativeExec {
                base_cursor: usize,
                res: xrpl_tx_engine::ApplyResult,
                read_keys: BTreeSet<Hash256>,
                delta: Vec<(Hash256, Option<STObject>)>,
                drops_burned: u64,
            }

            enum SpecSlot {
                /// Not yet speculatively executed (or deferred due to same-sender in an earlier wave).
                Pending,
                /// Speculatively executed against `view` state at `base_cursor`.
                Executed(SpeculativeExec),
                /// Must execute sequentially when `cursor` reaches it (e.g. `used_succ` or error).
                ForceSequential,
            }

            fn is_spec_invalidated(
                spec: &SpeculativeExec,
                last_write_cursor: &HashMap<Hash256, usize>,
            ) -> bool {
                spec.read_keys.iter().any(|k| {
                    last_write_cursor
                        .get(k)
                        .is_some_and(|&w| w >= spec.base_cursor)
                }) || spec.delta.iter().any(|(k, _)| {
                    last_write_cursor
                        .get(k)
                        .is_some_and(|&w| w >= spec.base_cursor)
                })
            }

            fn uses_orderbook_succ(tx_obj: &STObject) -> bool {
                let Some(raw_type) = tx_obj.get_u16(&sf::TRANSACTION_TYPE) else {
                    return false;
                };
                match TransactionType::from_u16(raw_type) {
                    Some(TransactionType::OfferCreate) => true,
                    Some(TransactionType::Payment) => {
                        tx_obj.get(&sf::PATHS).is_some() || tx_obj.get(&sf::SEND_MAX).is_some()
                    }
                    _ => false,
                }
            }

            fn is_block_stm_barrier(tx_obj: &STObject) -> bool {
                if xrpl_tx_engine::is_pseudo_tx(tx_obj) {
                    return true;
                }
                let Some(raw_type) = tx_obj.get_u16(&sf::TRANSACTION_TYPE) else {
                    return true;
                };
                matches!(
                    TransactionType::from_u16(raw_type),
                    None | Some(
                        TransactionType::AccountDelete
                            | TransactionType::Batch
                            | TransactionType::EnableAmendment
                            | TransactionType::SetFee
                            | TransactionType::UNLModify
                    )
                )
            }

            #[allow(clippy::too_many_arguments)]
            fn apply_one_sequential<'a>(
                engine: &TransactionEngine,
                view: &mut OpenView,
                ptx: PreparedTx<'a>,
                base_flags: ApplyFlags,
                applied_txs: &mut Vec<Hash256>,
                failed_txs: &mut Vec<Hash256>,
                next_remaining: &mut Vec<PreparedTx<'a>>,
                changes: &mut usize,
            ) -> Result<(), ConsensusError> {
                let flags = if ptx.sig_preverified {
                    base_flags | ApplyFlags::PREVERIFIED_SIG
                } else {
                    base_flags
                };
                // Match `rippled::BuildLedger` (`BuildLedger.cpp:168-173`): isolate per-tx
                // execution errors into `failed_txs` instead of aborting the entire ledger close.
                let res = match engine.apply_precomputed(
                    view,
                    &ptx.tx_obj,
                    ptx.tx_id,
                    Some(ptx.raw_tx),
                    flags,
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::warn!(
                            tx_id = %ptx.tx_id,
                            error = %e,
                            "per-tx execution error isolated into failed_txs"
                        );
                        failed_txs.push(ptx.tx_id);
                        return Ok(());
                    }
                };
                if res.applied {
                    applied_txs.push(ptx.tx_id);
                    *changes += 1;
                } else if res.ter.is_tef_failure()
                    || res.ter.is_tem_malformed()
                    || res.ter.is_tel_local()
                {
                    failed_txs.push(ptx.tx_id);
                } else {
                    next_remaining.push(ptx);
                }
                Ok(())
            }

            let mut applied_txs = Vec::new();
            let mut failed_txs = Vec::new();

            let prep_rules = view.rules().clone();
            fn prepare_one<'a>(
                otx: &'a OrderedTx,
                prep_rules: &xrpl_tx_engine::Rules,
            ) -> Result<PreparedTx<'a>, Hash256> {
                let tx_obj = match otx.decoded_tx.as_deref() {
                    Some(decoded) => std::borrow::Cow::Borrowed(decoded),
                    None => {
                        let Ok(obj) = xrpl_codec::deserialize_with_options(&otx.raw_tx, false)
                        else {
                            return Err(otx.tx_id);
                        };
                        std::borrow::Cow::Owned(obj)
                    }
                };
                let sig_preverified = !xrpl_tx_engine::is_pseudo_tx(&tx_obj)
                    && xrpl_tx_engine::check_preflight_signatures(
                        &tx_obj,
                        ApplyFlags::NONE,
                        prep_rules,
                    )
                    .is_tes_success();
                Ok(PreparedTx {
                    tx_id: otx.tx_id,
                    raw_tx: &otx.raw_tx,
                    tx_obj,
                    sig_preverified,
                })
            }

            let preverify_started = Instant::now();
            let prepared_results: Vec<Result<PreparedTx<'_>, Hash256>> =
                if allow_parallel && req.ordered_txs.len() >= PARALLEL_PREVERIFY_THRESHOLD {
                    use rayon::prelude::*;
                    req.ordered_txs
                        .par_iter()
                        .map(|otx| prepare_one(otx, &prep_rules))
                        .collect()
                } else {
                    req.ordered_txs
                        .iter()
                        .map(|otx| prepare_one(otx, &prep_rules))
                        .collect()
                };

            let mut remaining: Vec<PreparedTx> = Vec::with_capacity(prepared_results.len());
            for res in prepared_results {
                match res {
                    Ok(p) => remaining.push(p),
                    Err(id) => failed_txs.push(id),
                }
            }

            // Parallel Bonneville RecordCache prefetch before Pass 1: warm AccountRoots,
            // IOU trustlines, AMM pools, owner dirs, and singleton metadata concurrently
            // across rayon workers before speculative execution begins.
            if allow_parallel && remaining.len() >= PARALLEL_BLOCK_STM_THRESHOLD {
                if let Some(flat_snap) = &flat_snap_opt {
                    let keys = collect_block_stm_prefetch_keys(
                        remaining.iter().map(|ptx| ptx.tx_obj.as_ref()),
                    );
                    if !keys.is_empty() {
                        use rayon::prelude::*;
                        keys.par_iter().for_each(|k| {
                            let _ = flat_snap.get(k);
                        });
                    }
                }
            }

            let preverify_ms =
                u64::try_from(preverify_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            store_metrics
                .close_last_preverify_ms
                .store(preverify_ms, Ordering::Relaxed);

            // Align with rippled BuildLedger.cpp::applyTransactions: retry passes with
            // ApplyFlags::RETRY followed by a final non-retry pass.
            let exec_started = Instant::now();
            let mut certain_retry = true;

            for pass in 0..LEDGER_TOTAL_PASSES {
                let base_flags = if certain_retry {
                    ApplyFlags::RETRY
                } else {
                    ApplyFlags::NONE
                };
                let mut changes = 0usize;
                let mut next_remaining = Vec::with_capacity(remaining.len());

                if allow_parallel
                    && pass == 0
                    && certain_retry
                    && remaining.len() >= PARALLEL_BLOCK_STM_THRESHOLD
                {
                    let mut remaining_slots: Vec<Option<PreparedTx>> =
                        remaining.into_iter().map(Some).collect();
                    let mut idx = 0usize;
                    while idx < remaining_slots.len() {
                        let is_barrier = remaining_slots[idx]
                            .as_ref()
                            .is_none_or(|ptx| is_block_stm_barrier(&ptx.tx_obj));
                        if is_barrier {
                            let ptx = remaining_slots[idx].take().expect("slot present");
                            idx += 1;
                            apply_one_sequential(
                                &engine,
                                &mut view,
                                ptx,
                                base_flags,
                                &mut applied_txs,
                                &mut failed_txs,
                                &mut next_remaining,
                                &mut changes,
                            )?;
                            continue;
                        }

                        let win_start = idx;
                        let mut win_end = win_start;
                        while win_end < remaining_slots.len()
                            && win_end - win_start < BLOCK_STM_WINDOW_SIZE
                            && remaining_slots[win_end]
                                .as_ref()
                                .is_some_and(|ptx| !is_block_stm_barrier(&ptx.tx_obj))
                        {
                            win_end += 1;
                        }
                        idx = win_end;

                        if win_end - win_start < 2 {
                            let ptx = remaining_slots[win_start].take().expect("slot present");
                            apply_one_sequential(
                                &engine,
                                &mut view,
                                ptx,
                                base_flags,
                                &mut applied_txs,
                                &mut failed_txs,
                                &mut next_remaining,
                                &mut changes,
                            )?;
                            continue;
                        }

                        let win_len = win_end - win_start;
                        let mut cursor = 0usize;
                        let mut waves_run = 0usize;
                        let mut last_write_cursor: HashMap<Hash256, usize> = HashMap::new();
                        // Pre-mark orderbook-scanning txs (OfferCreate, path/SendMax Payment)
                        // as ForceSequential so they execute once instead of running speculatively
                        // in parallel, tripping `succ_tracker`, getting discarded, and re-running.
                        let mut spec_slots: Vec<SpecSlot> = remaining_slots[win_start..win_end]
                            .iter()
                            .map(|slot| {
                                if slot
                                    .as_ref()
                                    .is_some_and(|ptx| uses_orderbook_succ(&ptx.tx_obj))
                                {
                                    SpecSlot::ForceSequential
                                } else {
                                    SpecSlot::Pending
                                }
                            })
                            .collect();
                        let tx_senders: Vec<Option<AccountId>> = remaining_slots
                            [win_start..win_end]
                            .iter()
                            .map(|slot| {
                                slot.as_ref()
                                    .and_then(|ptx| ptx.tx_obj.get_account(&sf::ACCOUNT))
                            })
                            .collect();

                        view.set_write_tracking(true);

                        while cursor < win_len {
                            let cursor_needs_exec = match &spec_slots[cursor] {
                                SpecSlot::Pending => true,
                                SpecSlot::Executed(spec) => {
                                    is_spec_invalidated(spec, &last_write_cursor)
                                }
                                SpecSlot::ForceSequential => false,
                            };

                            if cursor_needs_exec && waves_run < BLOCK_STM_MAX_WAVES {
                                // Selectively schedule only pending or invalidated suffix txs
                                // whose sender is not already claimed by an earlier uncommitted
                                // tx in this window, preserving all still-valid speculative results.
                                let mut wave_indices: Vec<usize> =
                                    Vec::with_capacity(win_len - cursor);
                                let mut wave_senders: HashSet<AccountId> = HashSet::new();
                                for j in cursor..win_len {
                                    let needs_exec = match &spec_slots[j] {
                                        SpecSlot::Pending => true,
                                        SpecSlot::Executed(spec) => {
                                            is_spec_invalidated(spec, &last_write_cursor)
                                        }
                                        SpecSlot::ForceSequential => false,
                                    };
                                    if !needs_exec {
                                        if let Some(acct) = tx_senders[j] {
                                            wave_senders.insert(acct);
                                        }
                                        continue;
                                    }
                                    if let Some(acct) = tx_senders[j] {
                                        if !wave_senders.insert(acct) {
                                            spec_slots[j] = SpecSlot::Pending;
                                            continue;
                                        }
                                    }
                                    wave_indices.push(j);
                                }

                                if wave_indices.len() >= 2 {
                                    waves_run += 1;
                                    let base_overlay = view.snapshot_overlay();
                                    let base_drops = view.header().drops;
                                    let base_cursor = cursor;

                                    let wave_results: Vec<(usize, SpecSlot)> = {
                                        use rayon::prelude::*;
                                        wave_indices
                                            .par_iter()
                                            .map(|&j| {
                                                let Some(ptx) =
                                                    remaining_slots[win_start + j].as_ref()
                                                else {
                                                    return (j, SpecSlot::ForceSequential);
                                                };
                                                let read_tracker =
                                                    Arc::new(Mutex::new(BTreeSet::new()));
                                                let succ_tracker = Arc::new(AtomicBool::new(false));
                                                let mut spec_view = view.fork_speculative(
                                                    Arc::clone(&base_overlay),
                                                    Arc::clone(&read_tracker),
                                                    Arc::clone(&succ_tracker),
                                                );
                                                let flags = if ptx.sig_preverified {
                                                    base_flags | ApplyFlags::PREVERIFIED_SIG
                                                } else {
                                                    base_flags
                                                };
                                                let Ok(res) = engine.apply_precomputed(
                                                    &mut spec_view,
                                                    &ptx.tx_obj,
                                                    ptx.tx_id,
                                                    Some(ptx.raw_tx),
                                                    flags,
                                                ) else {
                                                    return (j, SpecSlot::ForceSequential);
                                                };
                                                if succ_tracker.load(Ordering::Relaxed) {
                                                    return (j, SpecSlot::ForceSequential);
                                                }
                                                let Ok(read_keys) =
                                                    read_tracker.lock().map(|g| g.clone())
                                                else {
                                                    return (j, SpecSlot::ForceSequential);
                                                };
                                                let delta = spec_view.take_speculative_delta();
                                                let drops_burned = base_drops
                                                    .saturating_sub(spec_view.header().drops);
                                                let consistent = if res.applied {
                                                    res.meta.is_some()
                                                } else {
                                                    delta.is_empty() && drops_burned == 0
                                                };
                                                if !consistent {
                                                    return (j, SpecSlot::ForceSequential);
                                                }
                                                (
                                                    j,
                                                    SpecSlot::Executed(SpeculativeExec {
                                                        base_cursor,
                                                        res,
                                                        read_keys,
                                                        delta,
                                                        drops_burned,
                                                    }),
                                                )
                                            })
                                            .collect()
                                    };

                                    for (j, slot) in wave_results {
                                        spec_slots[j] = slot;
                                    }
                                }
                            }

                            let ptx = remaining_slots[win_start + cursor]
                                .take()
                                .expect("slot present");
                            let slot =
                                std::mem::replace(&mut spec_slots[cursor], SpecSlot::Pending);
                            let can_commit = match &slot {
                                SpecSlot::Executed(spec) => {
                                    !view.tx_exists(&ptx.tx_id)
                                        && !is_spec_invalidated(spec, &last_write_cursor)
                                }
                                SpecSlot::Pending | SpecSlot::ForceSequential => false,
                            };

                            if can_commit {
                                let SpecSlot::Executed(spec) = slot else {
                                    unreachable!("can_commit implies Executed");
                                };
                                if spec.res.applied {
                                    for (k, _) in &spec.delta {
                                        last_write_cursor.insert(*k, cursor);
                                    }
                                    let meta = spec.res.meta.expect("checked is_some");
                                    view.commit_speculative_tx(
                                        ptx.tx_id,
                                        ptx.raw_tx,
                                        meta,
                                        spec.delta,
                                        spec.drops_burned,
                                    )
                                    .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;
                                    let _ = view.drain_tracked_writes();
                                    applied_txs.push(ptx.tx_id);
                                    changes += 1;
                                } else if spec.res.ter.is_tef_failure()
                                    || spec.res.ter.is_tem_malformed()
                                    || spec.res.ter.is_tel_local()
                                {
                                    failed_txs.push(ptx.tx_id);
                                } else {
                                    next_remaining.push(ptx);
                                }
                            } else {
                                let _ = view.drain_tracked_writes();
                                apply_one_sequential(
                                    &engine,
                                    &mut view,
                                    ptx,
                                    base_flags,
                                    &mut applied_txs,
                                    &mut failed_txs,
                                    &mut next_remaining,
                                    &mut changes,
                                )?;
                                for k in view.drain_tracked_writes() {
                                    last_write_cursor.insert(k, cursor);
                                }
                            }

                            cursor += 1;
                        }

                        view.set_write_tracking(false);
                    }
                } else {
                    for ptx in remaining {
                        apply_one_sequential(
                            &engine,
                            &mut view,
                            ptx,
                            base_flags,
                            &mut applied_txs,
                            &mut failed_txs,
                            &mut next_remaining,
                            &mut changes,
                        )?;
                    }
                }

                remaining = next_remaining;
                if changes == 0 && !certain_retry {
                    break;
                }
                if changes == 0 || pass >= LEDGER_RETRY_PASSES {
                    certain_retry = false;
                }
            }
            let retried_txs: Vec<Hash256> = remaining.into_iter().map(|otx| otx.tx_id).collect();
            let tx_exec_ms = u64::try_from(exec_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            store_metrics
                .close_last_tx_exec_ms
                .store(tx_exec_ms, Ordering::Relaxed);

            let validation_amendments = if view.seq().saturating_add(1).is_multiple_of(256) {
                let enabled_set: BTreeSet<Hash256> = view
                    .read(&Keylet::amendments())
                    .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?
                    .as_ref()
                    .map(read_enabled_amendments)
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
                amendment_table.do_validation(&enabled_set)
            } else {
                Vec::new()
            };

            let close_flags = if req.close_time_agreed {
                0
            } else {
                LCF_NO_CONSENSUS_TIME
            };

            let (header, tx_map, shamap_state) = if view.is_externally_backed() {
                let encode_started = Instant::now();
                let changes = view
                    .take_dirty_changes()
                    .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;
                let encode_ms =
                    u64::try_from(encode_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                store_metrics
                    .close_last_encode_ms
                    .store(encode_ms, Ordering::Relaxed);
                let flat_lock = flat.as_ref().ok_or_else(|| {
                    ConsensusError::ExecutionFailed("bonneville flat state missing".into())
                })?;
                let diff_count = changes.len();
                let closed_seq = req.parent_header.ledger_seq.saturating_add(1);
                let started = Instant::now();
                let header = {
                    let mut flat = flat_lock.lock().map_err(|_| {
                        ConsensusError::ExecutionFailed(
                            "bonneville flat state lock poisoned".into(),
                        )
                    })?;
                    let header = if flat.latest_seq() == req.parent_header.ledger_seq
                        && flat.root_hash() == req.parent_header.account_hash
                    {
                        // Fast path (normal ledger close): single-pass hash, tree update,
                        // header finalization, and durable commit without preview+rollback.
                        let mut built_header = None;
                        flat.apply_ledger_with_header(closed_seq, &changes, |account_hash| {
                            let hdr = view.close_with_account_hash(
                                req.close_time,
                                req.close_time_resolution,
                                close_flags,
                                account_hash,
                            );
                            let raw = hdr.encode_raw(false);
                            built_header = Some(hdr);
                            raw
                        })
                        .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;
                        built_header.expect("apply_ledger_with_header invokes header builder")
                    } else {
                        // Fallback (already-applied or same-seq fork replacement): preview
                        // against parent_seq, then verify or replace the tip.
                        let account_hash = flat
                            .preview_root_at(req.parent_header.ledger_seq, &changes)
                            .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?
                            .ok_or_else(|| {
                                ConsensusError::ExecutionFailed(format!(
                                    "parent seq {} evicted from Bonneville before close",
                                    req.parent_header.ledger_seq
                                ))
                            })?;
                        let header = view.close_with_account_hash(
                            req.close_time,
                            req.close_time_resolution,
                            close_flags,
                            account_hash,
                        );
                        let header_raw = header.encode_raw(false);
                        if flat.root_at(closed_seq) == Some(header.account_hash) {
                            // Already present in Bonneville with the exact same account_hash.
                        } else if flat.latest_seq() == closed_seq {
                            if flat.root_hash() != header.account_hash {
                                flat.replace_latest_ledger(closed_seq, &header_raw, &changes)
                                    .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;
                            }
                        } else {
                            return Err(ConsensusError::ExecutionFailed(format!(
                                "bonneville tip diverged before close: tip seq {} root {}, expected parent seq {} root {}",
                                flat.latest_seq(),
                                hex::encode_upper(flat.root_hash()),
                                req.parent_header.ledger_seq,
                                hex::encode_upper(req.parent_header.account_hash),
                            )));
                        }
                        header
                    };
                    let elapsed_ms =
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    store_metrics
                        .bonneville_latest_seq
                        .store(closed_seq, Ordering::Relaxed);
                    store_metrics
                        .bonneville_last_apply_ms
                        .store(elapsed_ms, Ordering::Relaxed);
                    store_metrics
                        .bonneville_last_diff_entries
                        .store(diff_count, Ordering::Relaxed);
                    header
                };
                let mut tx_map = view.tx_map().clone();
                tx_map.set_immutable();
                (header, tx_map, None)
            } else {
                let parent_snap = parent_snap_opt.expect("SHAMap path always loads parent_snap");
                let header = view
                    .try_close(req.close_time, req.close_time_resolution, close_flags)
                    .map_err(|e| {
                        ConsensusError::ExecutionFailed(format!("ledger view close failed: {e}"))
                    })?;

                let mut state_map = view.state_map().clone();
                let mut tx_map = view.tx_map().clone();
                state_map.set_immutable();
                tx_map.set_immutable();

                (header, tx_map, Some((state_map, parent_snap.state_map)))
            };

            Ok(ExecutedLedgerClose {
                header,
                tx_map,
                shamap_state,
                new_fees: *view.fees(),
                applied_txs,
                failed_txs,
                retried_txs,
                validation_amendments,
            })
        })();

        (req, res)
    }
}

impl LedgerManager {
    /// Phase 1 preparation (on-loop, <1ms): snapshots the parent ledger state, rules, fees,
    /// and amendments into a `Send + 'static` [`CloseLedgerJob`] that can execute off-loop.
    pub(crate) fn prepare_close_ledger(
        &mut self,
        req: CloseLedgerRequest,
    ) -> Result<CloseLedgerJob, ConsensusError> {
        self.prepare_close_ledger_with_mode(req, true)
    }

    fn prepare_close_ledger_with_mode(
        &mut self,
        req: CloseLedgerRequest,
        allow_parallel: bool,
    ) -> Result<CloseLedgerJob, ConsensusError> {
        let parent_hash = Hash256(req.parent_header.hash);
        let (view, parent_snap, flat_snap) = if let Some(snap) =
            self.flat_snapshot_for(&req.parent_header)
        {
            let rules = self
                .rules_for_header(&req.parent_header)
                .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;
            let backing: Arc<dyn StateBacking> = Arc::new(BonnevilleBacking {
                snap: Arc::clone(&snap),
            });
            (
                OpenView::new_closing_backed(&req.parent_header, backing, rules, self.fees),
                None,
                Some(snap),
            )
        } else {
            let parent_snap = self
                .get_snapshot(&parent_hash)
                .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?
                .ok_or_else(|| {
                    ConsensusError::ExecutionFailed(format!(
                        "parent ledger {parent_hash} not found in NodeStore"
                    ))
                })?;
            let rules = self
                .rules_for_snapshot(&parent_snap)
                .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;
            let mut v =
                OpenView::new_closing(&req.parent_header, &parent_snap.state_map, rules, self.fees);
            let _ = v.set_deferred_flush(true);
            (v, Some(parent_snap), None)
        };

        Ok(CloseLedgerJob {
            req,
            view,
            parent_snap,
            flat_snap,
            flat: self.flat.as_ref().map(Arc::clone),
            store_metrics: Arc::clone(&self.store_metrics),
            amendment_table: self.amendment_table.clone(),
            network_id: self.network_id,
            allow_parallel,
        })
    }

    /// Phase 2 commit (on-loop, <1ms): registers the finished off-loop [`ExecutedLedgerClose`]
    /// in in-memory caches/LCL state and builds the deferred [`PreparedLedgerStore`] job for
    /// `ledger-writer`.
    pub(crate) fn commit_closed_ledger(
        &mut self,
        executed: ExecutedLedgerClose,
    ) -> Result<(CloseLedgerResult, Option<PreparedLedgerStore>), ConsensusError> {
        let ExecutedLedgerClose {
            mut header,
            tx_map,
            shamap_state,
            new_fees,
            applied_txs,
            failed_txs,
            retried_txs,
            validation_amendments,
        } = executed;

        let closed_hash = header.hash256();
        let closed_seq = header.ledger_seq;
        let already_validated = self.is_hash_validated(closed_seq, &closed_hash);
        header.accepted = true;
        header.validated = already_validated;

        let prepared = match shamap_state {
            None => {
                if !already_validated
                    && !self.flat_tx_cache.contains_key(&closed_hash)
                    && !self.snapshots_by_hash.contains_key(&closed_hash)
                    && !self.pending_persist.contains_key(&closed_hash)
                    && !self.pending_flat_persist.contains(&closed_hash)
                {
                    self.pending_flat_persist.insert(closed_hash);
                    self.cache_flat_tx(closed_hash, header.clone(), tx_map.clone());
                    Some(PreparedLedgerStore {
                        kind: StoreJobKind::Closed,
                        store: Arc::clone(&self.store),
                        flat: self.flat.as_ref().map(Arc::clone),
                        metrics: Arc::clone(&self.store_metrics),
                        header: header.clone(),
                        state_map: None,
                        tx_map,
                        base: None,
                        flat_parent: None,
                        needs_write: true,
                        already_validated: false,
                        allow_replace_latest: !self.validated_seqs.contains(&closed_seq),
                    })
                } else {
                    None
                }
            }
            Some((state_map, parent_state_map)) => {
                if !already_validated
                    && !self.snapshots_by_hash.contains_key(&closed_hash)
                    && !self.pending_persist.contains_key(&closed_hash)
                {
                    let snap = LedgerSnapshot {
                        header: header.clone(),
                        state_map: state_map.clone(),
                        tx_map: tx_map.clone(),
                    };
                    self.pending_persist.insert(closed_hash, snap.clone());
                    self.cache_snapshot(closed_hash, snap);

                    Some(PreparedLedgerStore {
                        kind: StoreJobKind::Closed,
                        store: Arc::clone(&self.store),
                        flat: self.flat.as_ref().map(Arc::clone),
                        metrics: Arc::clone(&self.store_metrics),
                        header: header.clone(),
                        state_map: Some(state_map),
                        tx_map,
                        base: Some(parent_state_map.clone()),
                        flat_parent: Some(parent_state_map),
                        needs_write: true,
                        already_validated: false,
                        allow_replace_latest: !self.validated_seqs.contains(&closed_seq),
                    })
                } else {
                    None
                }
            }
        };

        if !self.validated_seqs.contains(&closed_seq) {
            self.seq_to_hash.insert(closed_seq, closed_hash);
        }
        self.lcl_hash = closed_hash;
        self.lcl_seq = closed_seq;
        // A `SetFee` applied in this ledger takes effect for the next open/closing view.
        self.fees = new_fees;

        Ok((
            CloseLedgerResult {
                header,
                applied_txs,
                failed_txs,
                retried_txs,
                validation_amendments,
            },
            prepared,
        ))
    }

    /// Executes a consensus ledger close synchronously and returns the deferred
    /// [`PreparedLedgerStore`] job so callers can offload NodeStore + Bonneville disk writes
    /// onto `ledger-writer`.
    pub(crate) fn close_ledger_deferred(
        &mut self,
        req: &CloseLedgerRequest,
    ) -> Result<(CloseLedgerResult, Option<PreparedLedgerStore>), ConsensusError> {
        self.close_ledger_deferred_with_mode(req, true)
    }

    fn close_ledger_deferred_with_mode(
        &mut self,
        req: &CloseLedgerRequest,
        allow_parallel: bool,
    ) -> Result<(CloseLedgerResult, Option<PreparedLedgerStore>), ConsensusError> {
        let job = self.prepare_close_ledger_with_mode(req.clone(), allow_parallel)?;
        let (_req, executed) = job.execute();
        self.commit_closed_ledger(executed?)
    }
}

impl LedgerExecutor for LedgerManager {
    fn close_ledger(&mut self, req: &CloseLedgerRequest) -> Result<LedgerHeader, ConsensusError> {
        self.close_ledger_with_outcome(req).map(|res| res.header)
    }

    fn close_ledger_with_outcome(
        &mut self,
        req: &CloseLedgerRequest,
    ) -> Result<CloseLedgerResult, ConsensusError> {
        let (result, prepared) = self.close_ledger_deferred(req)?;
        if let Some(job) = prepared {
            let persisted = job
                .persist()
                .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;
            self.mark_closed_persisted(persisted.hash)
                .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;
        }
        Ok(result)
    }
}

impl ConsensusAdaptor for LedgerManager {
    fn get_ledger(&self, hash: &Hash256) -> Option<LedgerHeader> {
        // Consensus asks for headers. Loading the trees for one would hold a full
        // state copy per lookup.
        self.get_header(hash)
    }

    fn get_tx_set(&self, hash: &Hash256) -> Option<TxSet> {
        self.tx_sets_cache.get(hash).cloned()
    }
}

fn update_skip_list(
    view: &mut OpenView,
    parent_header: &LedgerHeader,
) -> Result<(), ValidatorError> {
    if view.seq() <= 1 || parent_header.hash == [0u8; 32] {
        return Ok(());
    }
    let prev_index = parent_header.ledger_seq;
    let prev_hash = Hash256(parent_header.hash);

    if (prev_index & 0xFF) == 0 {
        let keylet = Keylet::skip(prev_index);
        let mut sle = match view.read(&keylet)? {
            Some(existing) => existing,
            None => build_skip_sle(Vec::new(), prev_index)?,
        };
        let mut hashes: Vec<Hash256> = sle
            .get_vector256(&sf::HASHES)
            .map(<[Hash256]>::to_vec)
            .unwrap_or_default();
        hashes.push(prev_hash);
        sle.set_vector256(sf::HASHES, hashes)?;
        sle.set_u32(sf::LAST_LEDGER_SEQUENCE, prev_index)?;
        view.raw_replace(keylet.key, &sle)?;
    }

    let short_keylet = Keylet::skip_list();
    let mut sle = match view.read(&short_keylet)? {
        Some(existing) => existing,
        None => build_skip_sle(Vec::new(), prev_index)?,
    };
    let mut hashes: Vec<Hash256> = sle
        .get_vector256(&sf::HASHES)
        .map(<[Hash256]>::to_vec)
        .unwrap_or_default();
    if hashes.len() >= 256 {
        let drain_count = hashes.len() - 255;
        hashes.drain(0..drain_count);
    }
    hashes.push(prev_hash);
    sle.set_vector256(sf::HASHES, hashes)?;
    sle.set_u32(sf::LAST_LEDGER_SEQUENCE, prev_index)?;
    view.raw_replace(short_keylet.key, &sle)?;
    Ok(())
}

fn build_skip_sle(hashes: Vec<Hash256>, prev_index: u32) -> Result<STObject, ValidatorError> {
    let mut sle = STObject::new();
    sle.set_u16(
        sf::LEDGER_ENTRY_TYPE,
        LedgerEntryType::LedgerHashes.as_u16(),
    )?;
    sle.set_u32(sf::FLAGS, 0)?;
    sle.set_vector256(sf::HASHES, hashes)?;
    sle.set_u32(sf::LAST_LEDGER_SEQUENCE, prev_index)?;
    Ok(sle)
}

fn build_amendment_table(cfg: &ValidatorConfig) -> AmendmentTable {
    let mut table = AmendmentTable::new();
    table.apply_config_amendments(&cfg.amendments);
    for (id, name) in &cfg.veto_amendments {
        table.apply_veto(*id, Some(name));
    }
    table
}

fn reset_node_db_dir(db_dir: &Path) -> Result<(), ValidatorError> {
    fs::create_dir_all(db_dir)?;
    for fname in [
        "txs.log",
        "txs.log.tmp",
        "nodes.log",
        "nodes.idx",
        "nodes.log.tmp",
        "nodes.idx.tmp",
        "validated.dat",
        "validated.dat.tmp",
        "journal.log",
        "checkpoint.bin",
        "checkpoint.bin.tmp",
        "LOCK",
    ] {
        let path = db_dir.join(fname);
        if path.exists() {
            fs::remove_file(&path)?;
        }
    }
    if let Ok(entries) = fs::read_dir(db_dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if name.starts_with("objects-") && name.ends_with(".log") {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
    Ok(())
}

/// Atomically writes and fsyncs `validated.dat` (`seq`, `hash`).
pub fn write_validated_tip(path: &Path, seq: u32, hash: Hash256) -> Result<(), ValidatorError> {
    let mut buf = [0u8; VALIDATED_TIP_LEN];
    buf[0..4].copy_from_slice(&VALIDATED_TIP_MAGIC);
    buf[4..8].copy_from_slice(&seq.to_be_bytes());
    buf[8..40].copy_from_slice(&hash.0);

    let tmp_path = path.with_extension("dat.tmp");
    {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(&buf)?;
        file.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    if let Some(parent) = path.parent() {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn read_validated_tip(path: &Path) -> Result<Option<(u32, Hash256)>, ValidatorError> {
    let Ok(bytes) = fs::read(path) else {
        return Ok(None);
    };
    if bytes.len() != VALIDATED_TIP_LEN || bytes[0..4] != VALIDATED_TIP_MAGIC {
        return Err(ValidatorError::Database(format!(
            "corrupt validated tip metadata at `{}`",
            path.display()
        )));
    }
    let seq = u32::from_be_bytes(bytes[4..8].try_into().expect("4-byte seq"));
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&bytes[8..40]);
    if seq == 0 || hash == [0u8; 32] {
        return Ok(None);
    }
    Ok(Some((seq, Hash256(hash))))
}

fn format_seq_range(start: u32, end: u32) -> String {
    if start == end {
        start.to_string()
    } else {
        format!("{start}-{end}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_codec::{serialize, sign_transaction, transaction_id, TransactionType};
    use xrpl_consensus::canonical_tx_order;
    use xrpl_tx_engine::load_mainnet_features_str;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/validator_unit_tmp")
            .join(format!(
                "{}_{}_{}",
                name,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn genesis_account_and_96_amendments_are_deterministic() {
        assert_eq!(
            genesis_account_id().to_base58(),
            "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
        );
        let features_txt = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/mainnet-features.txt"
        ));
        let pairs: Vec<(Hash256, String)> = load_mainnet_features_str(features_txt)
            .into_iter()
            .map(|(name, id)| (id, name))
            .collect();
        assert_eq!(pairs.len(), 96);

        let m1 =
            LedgerManager::new_in_memory_genesis(&pairs, FeeSettings::default(), None).unwrap();
        let m2 =
            LedgerManager::new_in_memory_genesis(&pairs, FeeSettings::default(), None).unwrap();
        assert_eq!(m1.lcl(), m2.lcl());
        assert_eq!(m1.complete_ledgers(), "1");
    }

    #[test]
    fn restart_restores_flags_complete_ledgers_and_state() {
        let dir = temp_dir("restart_flags");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;

        let l2_hash;
        {
            let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
            let (l1_seq, l1_hash) = mgr.lcl();
            assert_eq!(l1_seq, 1);

            // Build signed payment from genesis
            let genesis_seed = Seed::from_passphrase("masterpassphrase");
            let (pk, sk) = genesis_seed
                .derive_account_keypair(KeyType::Secp256k1)
                .unwrap();
            let dst = Seed::from_passphrase("dst")
                .derive_account_keypair(KeyType::Secp256k1)
                .unwrap()
                .0
                .account_id();
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
                .unwrap();
            tx.set_account(sf::ACCOUNT, pk.account_id()).unwrap();
            tx.set_account(sf::DESTINATION, dst).unwrap();
            tx.set_amount(sf::AMOUNT, xrpl_codec::STAmount::xrp(25_000_000).unwrap())
                .unwrap();
            tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
                .unwrap();
            tx.set_u32(sf::SEQUENCE, 1).unwrap();
            tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
                .unwrap();
            let mut tx_signed = tx.clone();
            sign_transaction(&mut tx_signed, pk.as_public_key(), sk.as_secret_key()).unwrap();
            let raw_tx = serialize(&tx_signed).unwrap();
            let _txid = transaction_id(&tx_signed).unwrap();

            let mut tx_set = TxSet::new();
            tx_set.insert_raw(raw_tx).unwrap();
            let ordered_txs = canonical_tx_order(&tx_set).unwrap();
            let l1_hdr = mgr.get_snapshot(&l1_hash).unwrap().unwrap().header;
            let req = CloseLedgerRequest {
                parent_header: l1_hdr,
                tx_set,
                ordered_txs,
                close_time: 100,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            let closed = mgr.close_ledger(&req).unwrap();
            l2_hash = closed.hash256();
            assert_eq!(closed.drops, K_MAX_NATIVE_N - 10);
            mgr.mark_validated(l2_hash, 2).unwrap();
            mgr.sync_on_shutdown().unwrap();
        }

        // Restart without --start
        cfg.start_fresh = false;
        let mut mgr2 = LedgerManager::open_or_init(&cfg).unwrap();
        assert_eq!(mgr2.lcl(), (2, l2_hash));
        assert_eq!(mgr2.validated(), (2, l2_hash));
        assert_eq!(mgr2.complete_ledgers(), "1-2");
        let snap2 = mgr2.get_snapshot_by_seq(2).unwrap().unwrap();
        assert!(snap2.header.accepted);
        assert!(snap2.header.validated);
        assert_eq!(snap2.header.drops, K_MAX_NATIVE_N - 10);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn restart_does_not_promote_unvalidated_closed_ledger_to_validated() {
        let dir = temp_dir("unvalidated_restart");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;

        let l1_hash;
        let l2_hash;
        let l3_unvalidated_hash;
        {
            let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
            let (_l1_seq, h1) = mgr.lcl();
            l1_hash = h1;
            let l1_hdr = mgr.get_snapshot(&l1_hash).unwrap().unwrap().header;

            // Close and validate ledger 2
            let req2 = CloseLedgerRequest {
                parent_header: l1_hdr,
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 100,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            let l2_hdr = mgr.close_ledger(&req2).unwrap();
            l2_hash = l2_hdr.hash256();
            mgr.mark_validated(l2_hash, 2).unwrap();

            // Close ledger 3 locally WITHOUT marking it validated (e.g., isolated/SIGTERM)
            let req3 = CloseLedgerRequest {
                parent_header: l2_hdr,
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 110,
                close_time_agreed: false,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            let l3_hdr = mgr.close_ledger(&req3).unwrap();
            l3_unvalidated_hash = l3_hdr.hash256();
            assert!(!mgr.is_seq_validated(3));
            mgr.sync_on_shutdown().unwrap();
        }

        // Restart without --start: must restore validated tip at seq=2, NOT seq=3
        cfg.start_fresh = false;
        let mut mgr2 = LedgerManager::open_or_init(&cfg).unwrap();
        assert_eq!(mgr2.validated(), (2, l2_hash));
        assert_eq!(mgr2.lcl(), (2, l2_hash));
        assert_eq!(mgr2.complete_ledgers(), "1-2");
        assert!(mgr2.is_seq_validated(1));
        assert!(mgr2.is_seq_validated(2));
        assert!(!mgr2.is_seq_validated(3));

        // Even if the unvalidated ledger 3 snapshot exists in NodeStore, it stays unvalidated
        let snap3 = mgr2.get_snapshot(&l3_unvalidated_hash).unwrap().unwrap();
        assert!(!snap3.header.validated);
        assert_eq!(
            mgr2.get_snapshot_by_seq(1).unwrap().unwrap().header.hash,
            l1_hash.0
        );

        let _ = fs::remove_dir_all(dir);
    }

    fn sign_payment(
        pk: &xrpl_crypto::AccountPublicKey,
        sk: &xrpl_crypto::AccountPrivateKey,
        dst: AccountId,
        drops: u64,
        seq: u32,
    ) -> (Hash256, Vec<u8>) {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, pk.account_id()).unwrap();
        tx.set_account(sf::DESTINATION, dst).unwrap();
        tx.set_amount(sf::AMOUNT, xrpl_codec::STAmount::xrp(drops).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        let mut tx_signed = tx;
        sign_transaction(&mut tx_signed, pk.as_public_key(), sk.as_secret_key()).unwrap();
        let raw_tx = serialize(&tx_signed).unwrap();
        let tx_id = transaction_id(&tx_signed).unwrap();
        (tx_id, raw_tx)
    }

    #[test]
    fn close_ledger_multipass_retries_unfunded_dependency_and_tracks_outcomes() {
        let mut mgr = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("genesis");
        let (l1_seq, l1_hash) = mgr.lcl();
        assert_eq!(l1_seq, 1);
        let l1_hdr = mgr.get_snapshot(&l1_hash).unwrap().unwrap().header;

        let (gpk, gsk) = Seed::from_passphrase("masterpassphrase")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let (apk, ask) = Seed::from_passphrase("alice-multipass")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let (bpk, _) = Seed::from_passphrase("bob-multipass")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();

        // Ordered deliberately with Alice -> Bob BEFORE Genesis -> Alice:
        // Pass 0 (ApplyFlags::RETRY): Alice->Bob gets TerNoAccount -> retried; Genesis->Alice applies (creates Alice at seq=2).
        // Pass 1: Alice->Bob now succeeds!
        // Also include a future-seq tx from Genesis (seq=99 -> TerPreSeq -> retried_txs)
        // and a stale-seq tx from Genesis (seq=1 duplicate or seq=0 without ticket -> failed_txs).
        let (id_alice_to_bob, raw_alice_to_bob) =
            sign_payment(&apk, &ask, bpk.account_id(), 20_000_000, 2);
        let (id_gen_to_alice, raw_gen_to_alice) =
            sign_payment(&gpk, &gsk, apk.account_id(), 50_000_000, 1);
        let (id_future, raw_future) = sign_payment(&gpk, &gsk, bpk.account_id(), 10_000_000, 99);
        let (id_self_tem, raw_self_tem) = sign_payment(&gpk, &gsk, gpk.account_id(), 10_000_000, 2);

        let mut tx_set = TxSet::new();
        for (id, raw) in [
            (id_alice_to_bob, &raw_alice_to_bob),
            (id_gen_to_alice, &raw_gen_to_alice),
            (id_future, &raw_future),
            (id_self_tem, &raw_self_tem),
        ] {
            tx_set.insert(id, raw.clone()).unwrap();
        }
        let ordered_txs = vec![
            OrderedTx {
                tx_id: id_alice_to_bob,
                account_key: [0x01; 32],
                seq_proxy: xrpl_consensus::SeqProxy::seq(2),
                raw_tx: raw_alice_to_bob,
                decoded_tx: None,
            },
            OrderedTx {
                tx_id: id_gen_to_alice,
                account_key: [0x02; 32],
                seq_proxy: xrpl_consensus::SeqProxy::seq(1),
                raw_tx: raw_gen_to_alice,
                decoded_tx: None,
            },
            OrderedTx {
                tx_id: id_future,
                account_key: [0x03; 32],
                seq_proxy: xrpl_consensus::SeqProxy::seq(99),
                raw_tx: raw_future,
                decoded_tx: None,
            },
            OrderedTx {
                tx_id: id_self_tem,
                account_key: [0x04; 32],
                seq_proxy: xrpl_consensus::SeqProxy::seq(2),
                raw_tx: raw_self_tem,
                decoded_tx: None,
            },
        ];

        let req = CloseLedgerRequest {
            parent_header: l1_hdr,
            tx_set,
            ordered_txs,
            close_time: 100,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let outcome = mgr.close_ledger_with_outcome(&req).unwrap();
        assert!(outcome.applied_txs.contains(&id_gen_to_alice));
        assert!(outcome.applied_txs.contains(&id_alice_to_bob));
        assert_eq!(outcome.applied_txs.len(), 2);
        assert_eq!(outcome.failed_txs, vec![id_self_tem]);
        assert_eq!(outcome.retried_txs, vec![id_future]);
        assert!(outcome.validation_amendments.is_empty());
        // Two transactions applied with Fee=10 each
        assert_eq!(outcome.header.drops, K_MAX_NATIVE_N - 20);
    }

    fn pseudo_tx_base(tx_type: TransactionType) -> STObject {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, tx_type.as_u16()).unwrap();
        tx.set_account(sf::ACCOUNT, AccountId::ZERO).unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(0).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, 0).unwrap();
        tx
    }

    fn close_with_pseudo_txs(
        mgr: &mut LedgerManager,
        parent_header: LedgerHeader,
        pseudo_txs: &[STObject],
    ) -> CloseLedgerResult {
        let mut tx_set = TxSet::new();
        let mut ordered_txs = Vec::new();
        for (i, tx) in pseudo_txs.iter().enumerate() {
            let tx_id = transaction_id(tx).unwrap();
            let raw_tx = serialize(tx).unwrap();
            tx_set.insert(tx_id, raw_tx.clone()).unwrap();
            ordered_txs.push(OrderedTx {
                tx_id,
                account_key: [u8::try_from(i).unwrap(); 32],
                seq_proxy: xrpl_consensus::SeqProxy::seq(0),
                raw_tx,
                decoded_tx: None,
            });
        }
        let seq = parent_header.ledger_seq + 1;
        let req = CloseLedgerRequest {
            parent_header,
            tx_set,
            ordered_txs,
            close_time: 100 + seq * 10,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let outcome = mgr.close_ledger_with_outcome(&req).unwrap();
        assert_eq!(outcome.header.ledger_seq, seq);
        assert_eq!(outcome.applied_txs.len(), pseudo_txs.len());
        outcome
    }

    #[test]
    fn close_ledger_syncs_fees_after_set_fee() {
        let mut mgr = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("genesis");
        let before = mgr.fees();
        let hdr = mgr.lcl_snapshot().unwrap().header;

        let mut set_fee = pseudo_tx_base(TransactionType::SetFee);
        for (field, drops) in [
            (sf::BASE_FEE_DROPS, before.base_drops + 15),
            (
                sf::RESERVE_BASE_DROPS,
                before.reserve_base_drops + 1_000_000,
            ),
            (
                sf::RESERVE_INCREMENT_DROPS,
                before.reserve_increment_drops + 200_000,
            ),
        ] {
            set_fee
                .set_amount(field, xrpl_codec::STAmount::xrp(drops).unwrap())
                .unwrap();
        }
        let outcome = close_with_pseudo_txs(&mut mgr, hdr, &[set_fee]);

        // The manager's fee schedule follows the ledger it just closed, so the next
        // open and closing views are built with the new fees without waiting for validation.
        let after = mgr.fees();
        assert_eq!(after.base_drops, before.base_drops + 15);
        assert_eq!(
            after.reserve_base_drops,
            before.reserve_base_drops + 1_000_000
        );
        assert_eq!(
            after.reserve_increment_drops,
            before.reserve_increment_drops + 200_000
        );
        assert_eq!(*mgr.new_open_view().unwrap().fees(), after);

        // An empty follow-up ledger keeps the new schedule.
        close_with_pseudo_txs(&mut mgr, outcome.header, &[]);
        assert_eq!(mgr.fees(), after);
    }

    #[test]
    fn close_ledger_updates_negative_unl_on_flag_ledgers() {
        let mut mgr = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("genesis");
        let (validator_pk, _) = Seed::from_passphrase("nunl-validator")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let validator_bytes = validator_pk.as_bytes().to_vec();

        let read_nunl = |mgr: &mut LedgerManager, hash: [u8; 32]| -> Option<STObject> {
            let snap = mgr.get_snapshot(&Hash256(hash)).unwrap().unwrap();
            snap.state_map
                .try_get(Keylet::negative_unl().key.as_bytes())
                .unwrap()
                .map(|raw| xrpl_codec::deserialize(raw).unwrap())
        };

        let mut hdr = mgr.lcl_snapshot().unwrap().header;
        for seq in 2..=512u32 {
            let pseudo_txs = if seq == 256 {
                let mut unl_modify = pseudo_tx_base(TransactionType::UNLModify);
                unl_modify.set_u8(sf::UNL_MODIFY_DISABLING, 1).unwrap();
                unl_modify.set_u32(sf::LEDGER_SEQUENCE, 256).unwrap();
                unl_modify
                    .set_vl(sf::UNL_MODIFY_VALIDATOR, validator_bytes.clone())
                    .unwrap();
                vec![unl_modify]
            } else {
                Vec::new()
            };
            hdr = close_with_pseudo_txs(&mut mgr, hdr, &pseudo_txs).header;

            if seq == 256 || seq == 511 {
                // Flag ledger 256 records the pending change; it stays pending until 512.
                let nunl = read_nunl(&mut mgr, hdr.hash).expect("NegativeUNL after UNLModify");
                assert_eq!(
                    nunl.get_vl(&sf::VALIDATOR_TO_DISABLE),
                    Some(validator_bytes.as_slice())
                );
                assert!(nunl.get_array(&sf::DISABLED_VALIDATORS).is_none());
            }
        }

        // Flag ledger 512 folds the pending entry into DisabledValidators before applying txs.
        let nunl = read_nunl(&mut mgr, hdr.hash).expect("NegativeUNL at 512");
        assert!(!nunl.contains(&sf::VALIDATOR_TO_DISABLE));
        let disabled = nunl.get_array(&sf::DISABLED_VALIDATORS).unwrap();
        assert_eq!(disabled.len(), 1);
        assert_eq!(
            disabled.0[0].1.get_vl(&sf::PUBLIC_KEY),
            Some(validator_bytes.as_slice())
        );
        assert_eq!(
            disabled.0[0].1.get_u32(&sf::FIRST_LEDGER_SEQUENCE),
            Some(512)
        );
    }

    #[test]
    fn close_ledger_with_outcome_supplies_amendments_on_voting_ledger_255() {
        let mut mgr = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("genesis");
        // Seed a supported DefaultYes, unenabled amendment so do_validation returns >= 1 vote
        let unenabled_id = feature_ids::FIX_CLEANUP3_1_3;
        assert!(!mgr.rules().enabled(&unenabled_id));

        let mut hdr = mgr.lcl_snapshot().unwrap().header;
        for seq in 2..=255u32 {
            let req = CloseLedgerRequest {
                parent_header: hdr,
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 100 + seq * 10,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            let outcome = mgr.close_ledger_with_outcome(&req).unwrap();
            assert_eq!(outcome.header.ledger_seq, seq);
            if seq == 255 {
                assert!(
                    outcome.validation_amendments.contains(&unenabled_id),
                    "voting ledger 255 must supply do_validation votes"
                );
            } else {
                assert!(outcome.validation_amendments.is_empty());
            }
            hdr = outcome.header;
        }
    }

    #[test]
    fn store_acquired_ledger_does_not_unvalidate_validated_snapshot() {
        let mut mgr = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("genesis");
        let l1_hdr = mgr.lcl_snapshot().unwrap().header;

        let req2 = CloseLedgerRequest {
            parent_header: l1_hdr.clone(),
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: 100,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let mut h2_hdr = mgr.close_ledger(&req2).unwrap();
        let h2 = h2_hdr.hash256();
        mgr.mark_validated(h2, 2).unwrap();
        let snap2_orig = mgr.get_snapshot(&h2).unwrap().unwrap();
        assert!(snap2_orig.header.validated);

        // Delayed network TMLedgerData arrives with validated=false for h2
        h2_hdr.validated = false;
        mgr.store_acquired_ledger(
            h2_hdr.clone(),
            snap2_orig.state_map.clone(),
            snap2_orig.tx_map.clone(),
        )
        .unwrap();

        // Closing and validating ledger 3 (exercises mark_validated early-break at seq 2)
        let req3 = CloseLedgerRequest {
            parent_header: snap2_orig.header.clone(),
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: 110,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let h3_hdr = mgr.close_ledger(&req3).unwrap();
        let h3 = h3_hdr.hash256();
        mgr.mark_validated(h3, 3).unwrap();

        assert!(
            mgr.get_snapshot(&h2).unwrap().unwrap().header.validated,
            "get_snapshot(&h_2) must keep validated == true"
        );
        assert!(
            mgr.get_snapshot_by_seq(2)
                .unwrap()
                .unwrap()
                .header
                .validated,
            "get_snapshot_by_seq(2) must keep validated == true"
        );
        assert!(ConsensusAdaptor::get_ledger(&mgr, &h2).unwrap().validated);
        assert_eq!(mgr.complete_ledgers(), "1-3");

        // A conflicting fork ledger at already-validated seq=2 must NOT overwrite seq_to_hash[2]
        let req2_fork = CloseLedgerRequest {
            parent_header: l1_hdr,
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: 120,
            close_time_agreed: false,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let mut fork_hdr = req2_fork.parent_header;
        fork_hdr.ledger_seq = 2;
        fork_hdr.close_time = 120;
        fork_hdr.parent_hash = snap2_orig.header.parent_hash;
        fork_hdr.account_hash = snap2_orig.header.account_hash;
        fork_hdr.tx_hash = snap2_orig.header.tx_hash;
        fork_hdr.update_hash();
        let fork_hash = fork_hdr.hash256();
        assert_ne!(fork_hash, h2);
        mgr.store_acquired_ledger(fork_hdr, snap2_orig.state_map, snap2_orig.tx_map)
            .unwrap();
        assert_eq!(
            mgr.get_snapshot_by_seq(2).unwrap().unwrap().header.hash,
            h2.0
        );
        assert!(
            mgr.get_snapshot_by_seq(2)
                .unwrap()
                .unwrap()
                .header
                .validated
        );
        assert!(
            !mgr.get_snapshot(&fork_hash)
                .unwrap()
                .unwrap()
                .header
                .validated
        );
    }

    #[test]
    fn close_ledger_with_outcome_does_not_unvalidate_already_validated_snapshot() {
        let mut mgr = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("genesis");
        let l1_hdr = mgr.lcl_snapshot().unwrap().header;
        let req2 = CloseLedgerRequest {
            parent_header: l1_hdr,
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: 100,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let h2 = mgr
            .close_ledger_with_outcome(&req2)
            .unwrap()
            .header
            .hash256();
        mgr.mark_validated(h2, 2).unwrap();
        assert!(mgr.get_snapshot(&h2).unwrap().unwrap().header.validated);

        // Re-closing the exact same request must not clobber validated == true
        let outcome2 = mgr.close_ledger_with_outcome(&req2).unwrap();
        assert!(outcome2.header.validated);
        assert!(mgr.get_snapshot(&h2).unwrap().unwrap().header.validated);
        assert!(
            mgr.get_snapshot_by_seq(2)
                .unwrap()
                .unwrap()
                .header
                .validated
        );
    }

    #[test]
    fn switch_lcl_does_not_overwrite_validated_seq_hash() {
        let mut mgr = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("genesis");
        let l1_hdr = mgr.lcl_snapshot().unwrap().header;
        let req2 = CloseLedgerRequest {
            parent_header: l1_hdr.clone(),
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: 100,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let h2 = mgr
            .close_ledger_with_outcome(&req2)
            .unwrap()
            .header
            .hash256();
        mgr.mark_validated(h2, 2).unwrap();

        let snap2 = mgr.get_snapshot(&h2).unwrap().unwrap();
        let mut fork_hdr = l1_hdr;
        fork_hdr.ledger_seq = 2;
        fork_hdr.close_time = 120;
        fork_hdr.parent_hash = snap2.header.parent_hash;
        fork_hdr.account_hash = snap2.header.account_hash;
        fork_hdr.tx_hash = snap2.header.tx_hash;
        fork_hdr.update_hash();
        let fork_hash = fork_hdr.hash256();
        assert_ne!(fork_hash, h2);

        mgr.store_acquired_ledger(fork_hdr, snap2.state_map, snap2.tx_map)
            .unwrap();
        mgr.switch_lcl(fork_hash, 2);

        assert_eq!(mgr.lcl(), (2, h2));
        assert_eq!(
            mgr.get_snapshot_by_seq(2).unwrap().unwrap().header.hash,
            h2.0
        );
        assert!(
            mgr.get_snapshot_by_seq(2)
                .unwrap()
                .unwrap()
                .header
                .validated
        );
    }

    #[test]
    fn unacquired_bootstrap_shutdown_does_not_brick_restart() {
        let dir = temp_dir("bootstrap_tip");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.start_fresh = false;
        cfg.standalone = false;
        cfg.resolved_node_db_path = dir;
        cfg.bootstrap_ledger = Some(Hash256([0x11; 32]));

        let mgr = LedgerManager::open_or_init(&cfg).unwrap();
        assert_eq!(mgr.validated(), (0, Hash256::ZERO));
        mgr.sync_on_shutdown().unwrap();
        drop(mgr);

        let mgr = LedgerManager::open_or_init(&cfg).expect("restart after unacquired bootstrap");
        assert_eq!(mgr.validated(), (0, Hash256::ZERO));
        drop(mgr);

        write_validated_tip(
            &cfg.resolved_node_db_path.join(VALIDATED_TIP_FILENAME),
            0,
            Hash256::ZERO,
        )
        .unwrap();
        let mgr = LedgerManager::open_or_init(&cfg).expect("seq 0 tip is not a ledger");
        assert_eq!(mgr.validated(), (0, Hash256::ZERO));
    }

    #[test]
    fn deferred_close_pins_snapshot_and_defers_validated_tip_until_persisted() {
        let dir = temp_dir("deferred_close");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.start_fresh = true;
        cfg.standalone = true;
        cfg.resolved_node_db_path = dir.clone();

        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        let l1_hdr = mgr.lcl_snapshot().unwrap().header;
        let req2 = CloseLedgerRequest {
            parent_header: l1_hdr,
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: 100,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let (outcome, prepared) = mgr.close_ledger_deferred(&req2).unwrap();
        let h2 = outcome.header.hash256();
        let job = prepared.expect("closed ledger should produce off-loop persist job");
        assert_eq!(job.kind, StoreJobKind::Closed);

        // Ledger 2 is immediately readable via Bonneville + lightweight tx cache even
        // before `job.persist()` runs, without allocating an in-RAM state `SHAMap`.
        assert!(mgr.has_ledger(&h2));
        assert!(mgr.get_resident_tx_map(&h2).is_some());
        assert!(mgr.flat_retains_header(&outcome.header));
        assert!(!mgr.resident_snapshots().contains(&h2));
        assert!(mgr.get_header(&h2).is_some());

        // Validating before disk persistence updates in-memory state but defers `validated.dat`.
        mgr.mark_validated(h2, 2).unwrap();
        assert_eq!(mgr.validated(), (2, h2));
        let tip_before = read_validated_tip(&dir.join(VALIDATED_TIP_FILENAME))
            .unwrap()
            .unwrap();
        assert_eq!(
            tip_before.0, 1,
            "validated.dat must not advance before persist"
        );

        // Once the off-loop writer persists the ledger, `mark_closed_persisted` flushes `validated.dat`.
        let persisted = job.persist().unwrap();
        mgr.mark_closed_persisted(persisted.hash).unwrap();
        let tip_after = read_validated_tip(&dir.join(VALIDATED_TIP_FILENAME))
            .unwrap()
            .unwrap();
        assert_eq!(tip_after, (2, h2));
    }

    #[test]
    fn bonneville_fast_forwards_across_sequence_gap() {
        // Build ledgers 1..=5 on a source manager, then store ledger 5 directly on a
        // destination manager anchored at ledger 1 (skipping 2..=4) using ledger 1 as base.
        let mut src = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("src genesis");
        let mut hdr = src.lcl_snapshot().unwrap().header;
        for seq in 2..=5u32 {
            let req = CloseLedgerRequest {
                parent_header: hdr,
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 100 + seq * 10,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            hdr = src.close_ledger(&req).unwrap();
        }
        let snap5 = src.get_snapshot(&hdr.hash256()).unwrap().unwrap();

        let dir = temp_dir("bonneville_gap_ff");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.start_fresh = true;
        cfg.standalone = true;
        cfg.resolved_node_db_path = dir;
        let mut dst = LedgerManager::open_or_init(&cfg).unwrap();
        assert_eq!(dst.nodestore_stats().bonneville_latest_seq, 1);

        let base1 = dst.lcl_snapshot().unwrap().state_map;
        dst.store_acquired_ledger_with_base(
            snap5.header.clone(),
            snap5.state_map.clone(),
            snap5.tx_map.clone(),
            Some(&base1),
        )
        .unwrap();

        let stats = dst.nodestore_stats();
        assert_eq!(
            stats.bonneville_latest_seq, 5,
            "Bonneville should fast-forward from seq 1 to seq 5 across a sequence gap"
        );
        assert_eq!(
            stats.load_ledger_from_disk_total, 0,
            "fast-forward from resident base should require zero disk reloads"
        );
    }

    #[test]
    fn finalize_acquired_store_caches_same_seq_fork_recovery_snapshot() {
        let mut mgr = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("genesis");
        let l1_hdr = mgr.lcl_snapshot().unwrap().header;
        let req2 = CloseLedgerRequest {
            parent_header: l1_hdr.clone(),
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: 100,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let local_h2 = mgr.close_ledger(&req2).unwrap().hash256();
        let snap2 = mgr.get_snapshot(&local_h2).unwrap().unwrap();
        assert_eq!(mgr.lcl(), (2, local_h2));

        // Acquire a competing preferred ledger at the exact same sequence (seq == lcl_seq == 2).
        let mut preferred_hdr = l1_hdr;
        preferred_hdr.ledger_seq = 2;
        preferred_hdr.close_time = 110;
        preferred_hdr.parent_hash = snap2.header.parent_hash;
        preferred_hdr.account_hash = snap2.header.account_hash;
        preferred_hdr.tx_hash = snap2.header.tx_hash;
        preferred_hdr.update_hash();
        let preferred_hash = preferred_hdr.hash256();
        assert_ne!(preferred_hash, local_h2);

        mgr.store_acquired_ledger(preferred_hdr, snap2.state_map, snap2.tx_map)
            .unwrap();
        assert!(
            mgr.get_resident_snapshot(&preferred_hash).is_some(),
            "same-seq fork recovery ledger must remain cached in RAM"
        );

        // Switching LCL and opening a new view must hit RAM with zero full-ledger disk reloads.
        mgr.switch_lcl(preferred_hash, 2);
        let _ = mgr.new_open_view().unwrap();
        assert_eq!(mgr.nodestore_stats().load_ledger_from_disk_total, 0);
    }

    #[test]
    fn close_ledger_1000_tx_parallel_throughput_and_determinism() {
        use std::time::Instant;
        use xrpl_codec::{serialize, sf, STAmount};
        use xrpl_crypto::{KeyType, Seed};

        const N: usize = 1_000;
        let mut mgr = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("genesis");
        let base_snap = mgr.lcl_snapshot().unwrap();
        let mut state_map = base_snap.state_map.snapshot();

        // Fund N distinct sender accounts + 1 receiver account in parent state.
        let (dst_pk, _) = Seed::from_passphrase("pitwall-bench-dst")
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let dst_acct = dst_pk.account_id();
        let mut dst_sle = STObject::new();
        dst_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        dst_sle.set_account(sf::ACCOUNT, dst_acct).unwrap();
        dst_sle
            .set_amount(sf::BALANCE, STAmount::xrp(50_000_000).unwrap())
            .unwrap();
        dst_sle.set_u32(sf::FLAGS, 0).unwrap();
        dst_sle.set_u32(sf::OWNER_COUNT, 0).unwrap();
        dst_sle.set_u32(sf::SEQUENCE, 1).unwrap();
        state_map
            .upsert(
                Keylet::account(&dst_acct).key.0,
                serialize(&dst_sle).unwrap(),
            )
            .unwrap();

        let mut ordered_txs: Vec<OrderedTx> = Vec::with_capacity(N);
        for i in 0..N {
            let (pk, sk) = Seed::from_passphrase(&format!("bench-sender-{i}"))
                .derive_account_keypair(KeyType::Ed25519)
                .unwrap();
            let acct = pk.account_id();
            let mut sle = STObject::new();
            sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
                .unwrap();
            sle.set_account(sf::ACCOUNT, acct).unwrap();
            sle.set_amount(sf::BALANCE, STAmount::xrp(50_000_000).unwrap())
                .unwrap();
            sle.set_u32(sf::FLAGS, 0).unwrap();
            sle.set_u32(sf::OWNER_COUNT, 0).unwrap();
            sle.set_u32(sf::SEQUENCE, 1).unwrap();
            state_map
                .upsert(Keylet::account(&acct).key.0, serialize(&sle).unwrap())
                .unwrap();

            let (tx_id, raw_tx) = sign_payment(&pk, &sk, dst_acct, 1_000, 1);
            ordered_txs.push(OrderedTx {
                tx_id,
                account_key: Keylet::account(&acct).key.0,
                seq_proxy: xrpl_consensus::SeqProxy::seq(1),
                raw_tx,
                decoded_tx: None,
            });
        }

        let mut parent_hdr = base_snap.header.clone();
        parent_hdr.ledger_seq = 2;
        parent_hdr.account_hash = state_map.root_hash();
        parent_hdr.update_hash();
        let parent_hash = parent_hdr.hash256();
        mgr.store_acquired_ledger(
            parent_hdr.clone(),
            state_map.clone(),
            SHAMap::new(SHAMapKind::TransactionWithMeta),
        )
        .unwrap();
        mgr.switch_lcl(parent_hash, 2);

        // 1. Serial baseline (single-threaded decode + sig verify + apply + close)
        let t_serial = Instant::now();
        let lcl_snap = mgr.lcl_snapshot().unwrap();
        let rules = mgr.rules_for_snapshot(&lcl_snap).unwrap();
        let mut serial_view =
            OpenView::new_closing(&parent_hdr, &state_map, rules, FeeSettings::default());
        update_skip_list(&mut serial_view, &parent_hdr).unwrap();
        let engine = TransactionEngine::new();
        let mut serial_applied = 0usize;
        for otx in &ordered_txs {
            let tx_obj = xrpl_codec::deserialize_with_options(&otx.raw_tx, false).unwrap();
            let res = engine
                .apply(&mut serial_view, &tx_obj, ApplyFlags::RETRY)
                .unwrap();
            if res.applied {
                serial_applied += 1;
            }
        }
        let serial_hdr = serial_view.close(100, 10, 0);
        let serial_ms = t_serial.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(serial_applied, N);

        // 2. Parallel close_ledger_inner (rayon decode + sig pre-verify + 16-branch SHAMap)
        let req = CloseLedgerRequest {
            parent_header: parent_hdr,
            tx_set: TxSet::new(),
            ordered_txs,
            close_time: 100,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let t_par = Instant::now();
        let (outcome, prepared) = mgr.close_ledger_deferred(&req).unwrap();
        let close_only_ms = t_par.elapsed().as_secs_f64() * 1000.0;
        if let Some(job) = prepared {
            let persisted = job.persist().unwrap();
            mgr.mark_closed_persisted(persisted.hash).unwrap();
        }
        let par_ms = t_par.elapsed().as_secs_f64() * 1000.0;

        assert_eq!(outcome.applied_txs.len(), N);
        assert_eq!(
            outcome.header.hash, serial_hdr.hash,
            "parallel close must produce bit-for-bit identical ledger hash"
        );
        assert_eq!(outcome.header.account_hash, serial_hdr.account_hash);
        assert_eq!(outcome.header.tx_hash, serial_hdr.tx_hash);

        let serial_tps = (N as f64) / (serial_ms / 1000.0);
        let par_tps = (N as f64) / (par_ms / 1000.0);
        let close_only_tps = (N as f64) / (close_only_ms / 1000.0);
        eprintln!(
            "1000-TX BENCH: serial={serial_ms:.2}ms ({serial_tps:.0} TPS) | close_only={close_only_ms:.2}ms ({close_only_tps:.0} TPS) | with_persist={par_ms:.2}ms ({par_tps:.0} TPS) | speedup={:.2}x",
            serial_ms / close_only_ms
        );
    }

    #[test]
    fn bonneville_background_compaction_preserves_active_snapshot_and_root() {
        let dir = temp_dir("bonneville_bg_compact");
        let ini = format!(
            "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
            dir.display(),
            dir.display()
        );
        let mut cfg = ValidatorConfig::from_ini_str(&ini, &dir).unwrap();
        cfg.start_fresh = true;
        let mgr = LedgerManager::open_or_init(&cfg).unwrap();
        assert!(mgr.has_bonneville());

        let (hdr_before, snap_before) = mgr
            .validated_state_snapshot()
            .expect("bonneville snapshot available");
        let acct_key = Keylet::account(&genesis_account_id()).key.0;
        let raw_before = snap_before
            .get(&acct_key)
            .unwrap()
            .expect("genesis account present");

        let job = mgr
            .begin_bonneville_compaction(CompactOptions {
                min_dead_ratio: 0.0,
                force_all: true,
                ..CompactOptions::default()
            })
            .unwrap()
            .expect("forced compaction job");
        let output = std::thread::spawn(move || job.execute())
            .join()
            .unwrap()
            .unwrap();
        let stats = mgr.commit_bonneville_compaction(output).unwrap();
        assert!(stats.segments_compacted >= 1);

        // Pre-compaction snapshot remains readable with identical bytes and root.
        assert_eq!(
            snap_before.get(&acct_key).unwrap().as_deref(),
            Some(raw_before.as_slice())
        );
        assert_eq!(snap_before.root_hash(), hdr_before.account_hash);
        drop(snap_before);

        // Post-compaction snapshot matches exact account root and bytes.
        let (hdr_after, snap_after) = mgr
            .validated_state_snapshot()
            .expect("post-compaction snapshot");
        assert_eq!(hdr_after.account_hash, hdr_before.account_hash);
        assert_eq!(snap_after.root_hash(), hdr_before.account_hash);
        assert_eq!(
            snap_after.get(&acct_key).unwrap().as_deref(),
            Some(raw_before.as_slice())
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn external_state_base_returns_none_for_target_at_or_below_tip() {
        let dir = temp_dir("ext_state_base_tip");
        let ini = format!(
            "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
            dir.display(),
            dir.display()
        );
        let mut cfg = ValidatorConfig::from_ini_str(&ini, &dir).unwrap();
        cfg.start_fresh = true;
        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        assert!(mgr.has_bonneville());
        // At genesis (tip_seq == 1), external_state_base is always None.
        assert!(mgr.external_state_base(2).is_none());

        // Close ledger 2 so Bonneville tip advances to 2.
        let parent = mgr.lcl_snapshot().unwrap().header;
        let req = CloseLedgerRequest {
            parent_header: parent,
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: 10,
            close_time_resolution: 10,
            close_time_agreed: true,
            consensus_fail: false,
        };
        mgr.close_ledger(&req).unwrap();
        assert_eq!(mgr.lcl_seq, 2);

        // Historical / same-seq targets must NOT prune against tip_seq == 2.
        assert!(mgr.external_state_base(1).is_none());
        assert!(mgr.external_state_base(2).is_none());
        // Newer target_seq > tip_seq uses Bonneville external base.
        assert!(mgr.external_state_base(3).is_some());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn local_node_source_is_lockfree_from_flat_mutex() {
        let dir = temp_dir("local_node_source_lockfree");
        let ini = format!(
            "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
            dir.display(),
            dir.display()
        );
        let mut cfg = ValidatorConfig::from_ini_str(&ini, &dir).unwrap();
        cfg.start_fresh = true;
        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        assert!(mgr.has_bonneville());

        let hdr = mgr.lcl_snapshot().unwrap().header;
        let root_hash = hdr.account_hash;
        let source = mgr.local_node_source();

        // Hold Mutex<FlatState> on the current thread while another thread queries
        // local_node_source(). If local_node_source() tried to lock Mutex<FlatState>,
        // this would deadlock immediately.
        let flat_lock = mgr.flat.as_ref().expect("bonneville enabled");
        let _held = flat_lock.lock().unwrap();

        let bytes = std::thread::spawn(move || source(&root_hash))
            .join()
            .unwrap()
            .expect("genesis state root must be served by local_node_source");
        assert_eq!(&bytes[..4], b"MIN\0");
        assert_eq!(bytes.len(), 4 + 16 * 32);

        drop(_held);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn close_ledger_deferred_predecoded_matches_raw_decode() {
        const N: usize = 40;
        let mut mgr_predecoded =
            LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
                .expect("genesis");
        let mut mgr_raw = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("genesis");

        let base_snap = mgr_predecoded.lcl_snapshot().unwrap();
        let mut state_map = base_snap.state_map.snapshot();

        let (dst_pk, _) = Seed::from_passphrase("predecode-dst")
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let dst_acct = dst_pk.account_id();
        let mut dst_sle = STObject::new();
        dst_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        dst_sle.set_account(sf::ACCOUNT, dst_acct).unwrap();
        dst_sle
            .set_amount(sf::BALANCE, xrpl_codec::STAmount::xrp(50_000_000).unwrap())
            .unwrap();
        dst_sle.set_u32(sf::FLAGS, 0).unwrap();
        dst_sle.set_u32(sf::OWNER_COUNT, 0).unwrap();
        dst_sle.set_u32(sf::SEQUENCE, 1).unwrap();
        state_map
            .upsert(
                Keylet::account(&dst_acct).key.0,
                serialize(&dst_sle).unwrap(),
            )
            .unwrap();

        let mut tx_set = TxSet::new();
        for i in 0..N {
            let (pk, sk) = Seed::from_passphrase(&format!("predecode-sender-{i}"))
                .derive_account_keypair(KeyType::Ed25519)
                .unwrap();
            let acct = pk.account_id();
            let mut sle = STObject::new();
            sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
                .unwrap();
            sle.set_account(sf::ACCOUNT, acct).unwrap();
            sle.set_amount(sf::BALANCE, xrpl_codec::STAmount::xrp(50_000_000).unwrap())
                .unwrap();
            sle.set_u32(sf::FLAGS, 0).unwrap();
            sle.set_u32(sf::OWNER_COUNT, 0).unwrap();
            sle.set_u32(sf::SEQUENCE, 1).unwrap();
            state_map
                .upsert(Keylet::account(&acct).key.0, serialize(&sle).unwrap())
                .unwrap();

            let (tx_id, raw_tx) = sign_payment(&pk, &sk, dst_acct, 1_000, 1);
            tx_set.insert(tx_id, raw_tx).unwrap();
        }

        let mut parent_hdr = base_snap.header.clone();
        parent_hdr.ledger_seq = 2;
        parent_hdr.account_hash = state_map.root_hash();
        parent_hdr.update_hash();
        let parent_hash = parent_hdr.hash256();

        for mgr in [&mut mgr_predecoded, &mut mgr_raw] {
            mgr.store_acquired_ledger(
                parent_hdr.clone(),
                state_map.clone(),
                SHAMap::new(SHAMapKind::TransactionWithMeta),
            )
            .unwrap();
            mgr.switch_lcl(parent_hash, 2);
        }

        let ordered_predecoded = canonical_tx_order(&tx_set).unwrap();
        assert_eq!(ordered_predecoded.len(), N);
        assert!(ordered_predecoded.iter().all(|o| o.decoded_tx.is_some()));

        let ordered_raw: Vec<OrderedTx> = ordered_predecoded
            .iter()
            .cloned()
            .map(|mut o| {
                o.decoded_tx = None;
                o
            })
            .collect();

        let req_predecoded = CloseLedgerRequest {
            parent_header: parent_hdr.clone(),
            tx_set: tx_set.clone(),
            ordered_txs: ordered_predecoded,
            close_time: 100,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let req_raw = CloseLedgerRequest {
            parent_header: parent_hdr,
            tx_set,
            ordered_txs: ordered_raw,
            close_time: 100,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };

        let (outcome_predecoded, _) = mgr_predecoded
            .close_ledger_deferred(&req_predecoded)
            .unwrap();
        let (outcome_raw, _) = mgr_raw.close_ledger_deferred(&req_raw).unwrap();

        assert_eq!(outcome_predecoded.applied_txs.len(), N);
        assert_eq!(outcome_predecoded.applied_txs, outcome_raw.applied_txs);
        assert_eq!(outcome_predecoded.header.hash, outcome_raw.header.hash);
        assert_eq!(
            outcome_predecoded.header.account_hash,
            outcome_raw.header.account_hash
        );
        assert_eq!(
            outcome_predecoded.header.tx_hash,
            outcome_raw.header.tx_hash
        );
    }

    #[test]
    fn block_stm_parallel_matches_sequential_bit_for_bit() {
        let dir_seq = temp_dir("block_stm_seq");
        let dir_par = temp_dir("block_stm_par");

        let make_mgr = |dir: &Path| {
            let ini = format!(
                "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
                dir.display(),
                dir.display()
            );
            let mut cfg = ValidatorConfig::from_ini_str(&ini, dir).unwrap();
            cfg.start_fresh = true;
            cfg.standalone = true;
            let mgr = LedgerManager::open_or_init(&cfg).unwrap();
            assert!(mgr.has_bonneville());
            mgr
        };

        let mut mgr_seq = make_mgr(&dir_seq);
        let mut mgr_par = make_mgr(&dir_par);

        let (gen_pk, gen_sk) = Seed::from_passphrase("masterpassphrase")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let gen_id = gen_pk.account_id();

        let sign_raw = |mut tx: STObject,
                        pk: &xrpl_crypto::AccountPublicKey,
                        sk: &xrpl_crypto::AccountPrivateKey|
         -> (Hash256, Vec<u8>) {
            tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
                .unwrap();
            sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
            let raw = serialize(&tx).unwrap();
            let id = transaction_id(&tx).unwrap();
            (id, raw)
        };

        let make_payment = |src_id: AccountId, dst_id: AccountId, drops: u64, seq: u32| {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
                .unwrap();
            tx.set_account(sf::ACCOUNT, src_id).unwrap();
            tx.set_account(sf::DESTINATION, dst_id).unwrap();
            tx.set_amount(sf::AMOUNT, xrpl_codec::STAmount::xrp(drops).unwrap())
                .unwrap();
            tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
                .unwrap();
            tx.set_u32(sf::SEQUENCE, seq).unwrap();
            tx
        };

        let usd = xrpl_codec::Currency::from_bytes([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'U', b'S', b'D', 0, 0, 0, 0, 0,
        ]);

        // Derive 40 funded accounts + 1 USD issuer + 30 fresh destinations.
        let accounts: Vec<_> = (0..40u32)
            .map(|i| {
                Seed::from_passphrase(&format!("block_stm_acct_{i}"))
                    .derive_account_keypair(KeyType::Secp256k1)
                    .unwrap()
            })
            .collect();
        let (issuer_pk, issuer_sk) = Seed::from_passphrase("block_stm_usd_issuer")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let issuer_id = issuer_pk.account_id();
        let destinations: Vec<AccountId> = (0..30u32)
            .map(|i| {
                Seed::from_passphrase(&format!("block_stm_dst_{i}"))
                    .derive_account_keypair(KeyType::Secp256k1)
                    .unwrap()
                    .0
                    .account_id()
            })
            .collect();

        // Ledger 2: fund all 40 accounts + issuer from Genesis (100 XRP each).
        let mut fund_set = TxSet::new();
        let mut gen_seq = 1u32;
        for (pk, _) in &accounts {
            let tx = make_payment(gen_id, pk.account_id(), 100_000_000, gen_seq);
            let (_, raw) = sign_raw(tx, &gen_pk, &gen_sk);
            fund_set.insert_raw(raw).unwrap();
            gen_seq += 1;
        }
        {
            let tx = make_payment(gen_id, issuer_id, 100_000_000, gen_seq);
            let (_, raw) = sign_raw(tx, &gen_pk, &gen_sk);
            fund_set.insert_raw(raw).unwrap();
        }
        let fund_ordered = canonical_tx_order(&fund_set).unwrap();
        let l1_hdr = mgr_seq.lcl_snapshot().unwrap().header;
        let fund_req = CloseLedgerRequest {
            parent_header: l1_hdr,
            tx_set: fund_set,
            ordered_txs: fund_ordered,
            close_time: 100,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let l2_seq = mgr_seq.close_ledger(&fund_req).unwrap();
        let l2_par = mgr_par.close_ledger(&fund_req).unwrap();
        assert_eq!(l2_seq.hash, l2_par.hash);

        let base_seq = {
            let snap = mgr_seq.flat_snapshot_for(&l2_seq).unwrap();
            let raw = snap
                .get(&Keylet::account(&accounts[0].0.account_id()).key.0)
                .unwrap()
                .expect("funded account exists");
            STObject::from_bytes(&raw)
                .unwrap()
                .get_u32(&sf::SEQUENCE)
                .unwrap()
        };

        // Ledger 3: mixed 64-tx workload:
        // - 30 disjoint XRP Payments (accounts[0..30] -> destinations[0..30], seq base_seq)
        // - 10 conflicting same-account sequences (accounts[30]: +0..4, accounts[31]: +0..3, accounts[32]: +0..3)
        // - 6 terPRE_SEQ / retry cases:
        //     accounts[33]: +0, +1, +2 (in-ledger chain)
        //     accounts[34]: +0 and +4 (+4 triggers terPRE_SEQ and stays retried)
        //     accounts[35]: +2 (triggers terPRE_SEQ and stays retried)
        // - 8 TrustSets (accounts[36..40] at +0 + accounts[0..4] at +1, all trusting issuer USD)
        // - 10 OfferCreates (accounts[36..40] at +1 + issuer at +0..6, creating & crossing USD/XRP offers)
        let mut tx_set = TxSet::new();

        // 1) 30 disjoint XRP Payments
        for i in 0..30usize {
            let (ref pk, ref sk) = accounts[i];
            let tx = make_payment(pk.account_id(), destinations[i], 25_000_000, base_seq);
            let (_, raw) = sign_raw(tx, pk, sk);
            tx_set.insert_raw(raw).unwrap();
        }

        // 2) 10 conflicting same-account sequences
        for offset in 0..4u32 {
            let (ref pk, ref sk) = accounts[30];
            let tx = make_payment(
                pk.account_id(),
                destinations[0],
                1_000_000,
                base_seq + offset,
            );
            let (_, raw) = sign_raw(tx, pk, sk);
            tx_set.insert_raw(raw).unwrap();
        }
        for offset in 0..3u32 {
            let (ref pk, ref sk) = accounts[31];
            let tx = make_payment(
                pk.account_id(),
                destinations[1],
                1_000_000,
                base_seq + offset,
            );
            let (_, raw) = sign_raw(tx, pk, sk);
            tx_set.insert_raw(raw).unwrap();
        }
        for offset in 0..3u32 {
            let (ref pk, ref sk) = accounts[32];
            let tx = make_payment(
                pk.account_id(),
                destinations[2],
                1_000_000,
                base_seq + offset,
            );
            let (_, raw) = sign_raw(tx, pk, sk);
            tx_set.insert_raw(raw).unwrap();
        }

        // 3) 6 terPRE_SEQ / retry cases
        for offset in 0..3u32 {
            let (ref pk, ref sk) = accounts[33];
            let tx = make_payment(
                pk.account_id(),
                destinations[3],
                1_000_000,
                base_seq + offset,
            );
            let (_, raw) = sign_raw(tx, pk, sk);
            tx_set.insert_raw(raw).unwrap();
        }
        for offset in [0u32, 4u32] {
            let (ref pk, ref sk) = accounts[34];
            let tx = make_payment(
                pk.account_id(),
                destinations[4],
                1_000_000,
                base_seq + offset,
            );
            let (_, raw) = sign_raw(tx, pk, sk);
            tx_set.insert_raw(raw).unwrap();
        }
        {
            let (ref pk, ref sk) = accounts[35];
            let tx = make_payment(pk.account_id(), destinations[5], 1_000_000, base_seq + 2);
            let (_, raw) = sign_raw(tx, pk, sk);
            tx_set.insert_raw(raw).unwrap();
        }

        // 4) 8 TrustSets
        let make_trust_set = |acct: AccountId, seq: u32| {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet as u16)
                .unwrap();
            tx.set_account(sf::ACCOUNT, acct).unwrap();
            tx.set_amount(
                sf::LIMIT_AMOUNT,
                xrpl_codec::STAmount::iou_from_u64(1_000, 0, false, usd, issuer_id).unwrap(),
            )
            .unwrap();
            tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
                .unwrap();
            tx.set_u32(sf::SEQUENCE, seq).unwrap();
            tx
        };
        for (pk, sk) in &accounts[36..40] {
            let tx = make_trust_set(pk.account_id(), base_seq);
            let (_, raw) = sign_raw(tx, pk, sk);
            tx_set.insert_raw(raw).unwrap();
        }
        for (pk, sk) in &accounts[0..4] {
            let tx = make_trust_set(pk.account_id(), base_seq + 1);
            let (_, raw) = sign_raw(tx, pk, sk);
            tx_set.insert_raw(raw).unwrap();
        }

        // 5) 10 OfferCreates (triggers OpenView::succ book scans & crossing)
        let make_offer_create = |acct: AccountId,
                                 taker_pays: xrpl_codec::STAmount,
                                 taker_gets: xrpl_codec::STAmount,
                                 seq: u32| {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
                .unwrap();
            tx.set_account(sf::ACCOUNT, acct).unwrap();
            tx.set_amount(sf::TAKER_PAYS, taker_pays).unwrap();
            tx.set_amount(sf::TAKER_GETS, taker_gets).unwrap();
            tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
                .unwrap();
            tx.set_u32(sf::SEQUENCE, seq).unwrap();
            tx
        };
        // 4 buyers offering XRP for USD
        for (pk, sk) in &accounts[36..40] {
            let tx = make_offer_create(
                pk.account_id(),
                xrpl_codec::STAmount::iou_from_u64(10, 0, false, usd, issuer_id).unwrap(),
                xrpl_codec::STAmount::xrp(5_000_000).unwrap(),
                base_seq + 1,
            );
            let (_, raw) = sign_raw(tx, pk, sk);
            tx_set.insert_raw(raw).unwrap();
        }
        // 6 issuer offers selling USD for XRP (crossing the book above)
        for offset in 0..6u32 {
            let tx = make_offer_create(
                issuer_id,
                xrpl_codec::STAmount::xrp(5_000_000).unwrap(),
                xrpl_codec::STAmount::iou_from_u64(10, 0, false, usd, issuer_id).unwrap(),
                base_seq + offset,
            );
            let (_, raw) = sign_raw(tx, &issuer_pk, &issuer_sk);
            tx_set.insert_raw(raw).unwrap();
        }

        let ordered_txs = canonical_tx_order(&tx_set).unwrap();
        assert_eq!(ordered_txs.len(), 64);

        let req = CloseLedgerRequest {
            parent_header: l2_seq.clone(),
            tx_set,
            ordered_txs,
            close_time: 110,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };

        let (res_seq, prep_seq) = mgr_seq
            .close_ledger_deferred_with_mode(&req, false)
            .unwrap();
        let (res_par, prep_par) = mgr_par.close_ledger_deferred_with_mode(&req, true).unwrap();

        assert!(res_seq.applied_txs.len() >= 60);
        assert_eq!(res_seq.retried_txs.len(), 2);

        // Bit-for-bit ledger header & outcome equality
        assert_eq!(res_par.header.hash, res_seq.header.hash);
        assert_eq!(res_par.header.account_hash, res_seq.header.account_hash);
        assert_eq!(res_par.header.tx_hash, res_seq.header.tx_hash);
        assert_eq!(res_par.header.drops, res_seq.header.drops);
        assert_eq!(res_par.applied_txs, res_seq.applied_txs);
        assert_eq!(res_par.failed_txs, res_seq.failed_txs);
        assert_eq!(res_par.retried_txs, res_seq.retried_txs);

        // Bit-for-bit equality of every single tx + TxMeta blob in tx_map
        let tx_map_seq = prep_seq.expect("seq prepared").tx_map;
        let tx_map_par = prep_par.expect("par prepared").tx_map;
        let leaves_seq: Vec<([u8; 32], Vec<u8>)> =
            tx_map_seq.iter().map(|(k, v)| (*k, v.to_vec())).collect();
        let leaves_par: Vec<([u8; 32], Vec<u8>)> =
            tx_map_par.iter().map(|(k, v)| (*k, v.to_vec())).collect();
        assert_eq!(leaves_par.len(), res_seq.applied_txs.len());
        assert_eq!(leaves_par, leaves_seq);

        let _ = std::fs::remove_dir_all(dir_seq);
        let _ = std::fs::remove_dir_all(dir_par);
    }

    #[test]
    fn block_stm_prefetch_extracts_trustlines_amm_and_singletons() {
        let acct = |label: &str| {
            Seed::from_passphrase(label)
                .derive_account_keypair(KeyType::Secp256k1)
                .unwrap()
                .0
                .account_id()
        };
        let alice = acct("prefetch_alice");
        let bob = acct("prefetch_bob");
        let carol = acct("prefetch_carol");
        let usd_issuer = acct("prefetch_usd_issuer");
        let eur_issuer = acct("prefetch_eur_issuer");
        let usd = xrpl_codec::Currency::from_bytes([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'U', b'S', b'D', 0, 0, 0, 0, 0,
        ]);
        let eur = xrpl_codec::Currency::from_bytes([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'E', b'U', b'R', 0, 0, 0, 0, 0,
        ]);

        // 1) Cross-currency IOU Payment (Amount=USD, SendMax=EUR) + TicketSequence
        let mut pay = STObject::new();
        pay.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        pay.set_account(sf::ACCOUNT, alice).unwrap();
        pay.set_account(sf::DESTINATION, bob).unwrap();
        pay.set_amount(
            sf::AMOUNT,
            xrpl_codec::STAmount::iou_from_u64(50, 0, false, usd, usd_issuer).unwrap(),
        )
        .unwrap();
        pay.set_amount(
            sf::SEND_MAX,
            xrpl_codec::STAmount::iou_from_u64(60, 0, false, eur, eur_issuer).unwrap(),
        )
        .unwrap();
        pay.set_u32(sf::TICKET_SEQUENCE, 7).unwrap();

        // 2) OfferCreate (TakerPays=USD, TakerGets=EUR) + OfferSequence
        let mut offer = STObject::new();
        offer
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
            .unwrap();
        offer.set_account(sf::ACCOUNT, carol).unwrap();
        offer
            .set_amount(
                sf::TAKER_PAYS,
                xrpl_codec::STAmount::iou_from_u64(10, 0, false, usd, usd_issuer).unwrap(),
            )
            .unwrap();
        offer
            .set_amount(
                sf::TAKER_GETS,
                xrpl_codec::STAmount::iou_from_u64(12, 0, false, eur, eur_issuer).unwrap(),
            )
            .unwrap();
        offer.set_u32(sf::OFFER_SEQUENCE, 42).unwrap();

        // 3) TrustSet (LimitAmount=USD)
        let mut trust = STObject::new();
        trust
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet as u16)
            .unwrap();
        trust.set_account(sf::ACCOUNT, bob).unwrap();
        trust
            .set_amount(
                sf::LIMIT_AMOUNT,
                xrpl_codec::STAmount::iou_from_u64(1_000, 0, false, usd, usd_issuer).unwrap(),
            )
            .unwrap();

        // 4) AMMDeposit (Asset=XRP, Asset2=USD)
        let asset_xrp = xrpl_codec::Issue::Xrp;
        let asset_usd = xrpl_codec::Issue::Iou {
            currency: usd,
            issuer: usd_issuer,
        };
        let mut amm_dep = STObject::new();
        amm_dep
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::AMMDeposit as u16)
            .unwrap();
        amm_dep.set_account(sf::ACCOUNT, alice).unwrap();
        amm_dep.set_issue(sf::ASSET, asset_xrp).unwrap();
        amm_dep.set_issue(sf::ASSET2, asset_usd).unwrap();
        amm_dep
            .set_amount(
                sf::AMOUNT,
                xrpl_codec::STAmount::iou_from_u64(25, 0, false, usd, usd_issuer).unwrap(),
            )
            .unwrap();

        // 5) AMMWithdraw (Asset=USD, Asset2=EUR)
        let asset_eur = xrpl_codec::Issue::Iou {
            currency: eur,
            issuer: eur_issuer,
        };
        let mut amm_wd = STObject::new();
        amm_wd
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::AMMWithdraw as u16)
            .unwrap();
        amm_wd.set_account(sf::ACCOUNT, carol).unwrap();
        amm_wd.set_issue(sf::ASSET, asset_usd).unwrap();
        amm_wd.set_issue(sf::ASSET2, asset_eur).unwrap();

        let keys = collect_block_stm_prefetch_keys([&pay, &offer, &trust, &amm_dep, &amm_wd]);
        let key_set: HashSet<[u8; 32]> = keys.iter().copied().collect();
        assert_eq!(key_set.len(), keys.len(), "keys must be deduplicated");

        // Singleton metadata
        assert!(key_set.contains(&Keylet::fees().key.0));
        assert!(key_set.contains(&Keylet::amendments().key.0));
        assert!(key_set.contains(&Keylet::skip_list().key.0));

        // Accounts + issuers
        for a in [alice, bob, carol, usd_issuer, eur_issuer] {
            assert!(key_set.contains(&Keylet::account(&a).key.0));
        }

        // Trustlines (Amount, SendMax, TakerPays, TakerGets, LimitAmount, AMM assets)
        assert!(key_set.contains(&Keylet::ripple_state(&alice, &usd_issuer, &usd).key.0));
        assert!(key_set.contains(&Keylet::ripple_state(&bob, &usd_issuer, &usd).key.0));
        assert!(key_set.contains(&Keylet::ripple_state(&alice, &eur_issuer, &eur).key.0));
        assert!(key_set.contains(&Keylet::ripple_state(&bob, &eur_issuer, &eur).key.0));
        assert!(key_set.contains(&Keylet::ripple_state(&carol, &usd_issuer, &usd).key.0));
        assert!(key_set.contains(&Keylet::ripple_state(&carol, &eur_issuer, &eur).key.0));

        // AMM pools
        assert!(key_set.contains(&Keylet::amm(&asset_xrp, &asset_usd).key.0));
        assert!(key_set.contains(&Keylet::amm(&asset_usd, &asset_eur).key.0));

        // Owner dirs, Offer, Ticket
        assert!(key_set.contains(&Keylet::owner_dir(&carol).key.0));
        assert!(key_set.contains(&Keylet::owner_dir(&bob).key.0));
        assert!(key_set.contains(&Keylet::offer(&carol, 42).key.0));
        assert!(key_set.contains(&Keylet::ticket(&alice, 7).key.0));
    }

    #[test]
    fn block_stm_high_contention_multi_wave_matches_sequential_bit_for_bit() {
        let dir_seq = temp_dir("block_stm_hc_seq");
        let dir_par = temp_dir("block_stm_hc_par");

        let make_mgr = |dir: &Path| {
            let ini = format!(
                "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
                dir.display(),
                dir.display()
            );
            let mut cfg = ValidatorConfig::from_ini_str(&ini, dir).unwrap();
            cfg.start_fresh = true;
            cfg.standalone = true;
            let mgr = LedgerManager::open_or_init(&cfg).unwrap();
            assert!(mgr.has_bonneville());
            mgr
        };

        let mut mgr_seq = make_mgr(&dir_seq);
        let mut mgr_par = make_mgr(&dir_par);

        let (gen_pk, gen_sk) = Seed::from_passphrase("masterpassphrase")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let gen_id = gen_pk.account_id();

        let sign_raw = |mut tx: STObject,
                        pk: &xrpl_crypto::AccountPublicKey,
                        sk: &xrpl_crypto::AccountPrivateKey|
         -> (Hash256, Vec<u8>) {
            tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
                .unwrap();
            sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
            let raw = serialize(&tx).unwrap();
            let id = transaction_id(&tx).unwrap();
            (id, raw)
        };

        let make_xrp_payment = |src_id: AccountId, dst_id: AccountId, drops: u64, seq: u32| {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
                .unwrap();
            tx.set_account(sf::ACCOUNT, src_id).unwrap();
            tx.set_account(sf::DESTINATION, dst_id).unwrap();
            tx.set_amount(sf::AMOUNT, xrpl_codec::STAmount::xrp(drops).unwrap())
                .unwrap();
            tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
                .unwrap();
            tx.set_u32(sf::SEQUENCE, seq).unwrap();
            tx
        };

        let make_iou_payment =
            |src_id: AccountId, dst_id: AccountId, amount: xrpl_codec::STAmount, seq: u32| {
                let mut tx = STObject::new();
                tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
                    .unwrap();
                tx.set_account(sf::ACCOUNT, src_id).unwrap();
                tx.set_account(sf::DESTINATION, dst_id).unwrap();
                tx.set_amount(sf::AMOUNT, amount).unwrap();
                tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
                    .unwrap();
                tx.set_u32(sf::SEQUENCE, seq).unwrap();
                tx
            };

        let make_trust_set = |acct: AccountId, limit: xrpl_codec::STAmount, seq: u32| {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet as u16)
                .unwrap();
            tx.set_account(sf::ACCOUNT, acct).unwrap();
            tx.set_amount(sf::LIMIT_AMOUNT, limit).unwrap();
            tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
                .unwrap();
            tx.set_u32(sf::SEQUENCE, seq).unwrap();
            tx
        };

        let make_offer_create = |acct: AccountId,
                                 taker_pays: xrpl_codec::STAmount,
                                 taker_gets: xrpl_codec::STAmount,
                                 seq: u32| {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
                .unwrap();
            tx.set_account(sf::ACCOUNT, acct).unwrap();
            tx.set_amount(sf::TAKER_PAYS, taker_pays).unwrap();
            tx.set_amount(sf::TAKER_GETS, taker_gets).unwrap();
            tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
                .unwrap();
            tx.set_u32(sf::SEQUENCE, seq).unwrap();
            tx
        };

        let usd = xrpl_codec::Currency::from_bytes([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'U', b'S', b'D', 0, 0, 0, 0, 0,
        ]);
        let eur = xrpl_codec::Currency::from_bytes([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'E', b'U', b'R', 0, 0, 0, 0, 0,
        ]);

        // 50 funded accounts + 2 IOU issuers + 1 hot hub destination + 25 disjoint destinations.
        let accounts: Vec<_> = (0..50u32)
            .map(|i| {
                Seed::from_passphrase(&format!("hc_acct_{i}"))
                    .derive_account_keypair(KeyType::Secp256k1)
                    .unwrap()
            })
            .collect();
        let (usd_pk, usd_sk) = Seed::from_passphrase("hc_usd_issuer")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let usd_id = usd_pk.account_id();
        let (eur_pk, eur_sk) = Seed::from_passphrase("hc_eur_issuer")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let eur_id = eur_pk.account_id();
        let (hub_pk, hub_sk) = Seed::from_passphrase("hc_hot_hub")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let hub_id = hub_pk.account_id();
        let disjoint_dsts: Vec<AccountId> = (0..25u32)
            .map(|i| {
                Seed::from_passphrase(&format!("hc_disjoint_dst_{i}"))
                    .derive_account_keypair(KeyType::Secp256k1)
                    .unwrap()
                    .0
                    .account_id()
            })
            .collect();

        // Ledger 2: fund all accounts, issuers, and hot hub.
        let mut fund_set = TxSet::new();
        let mut gen_seq = 1u32;
        for (pk, _) in &accounts {
            let tx = make_xrp_payment(gen_id, pk.account_id(), 200_000_000, gen_seq);
            fund_set
                .insert_raw(sign_raw(tx, &gen_pk, &gen_sk).1)
                .unwrap();
            gen_seq += 1;
        }
        for id in [usd_id, eur_id, hub_id] {
            let tx = make_xrp_payment(gen_id, id, 200_000_000, gen_seq);
            fund_set
                .insert_raw(sign_raw(tx, &gen_pk, &gen_sk).1)
                .unwrap();
            gen_seq += 1;
        }
        let fund_req = CloseLedgerRequest {
            parent_header: mgr_seq.lcl_snapshot().unwrap().header,
            ordered_txs: canonical_tx_order(&fund_set).unwrap(),
            tx_set: fund_set,
            close_time: 100,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let l2_seq = mgr_seq.close_ledger(&fund_req).unwrap();
        let l2_par = mgr_par.close_ledger(&fund_req).unwrap();
        assert_eq!(l2_seq.hash, l2_par.hash);

        let acct_seq = |mgr: &LedgerManager, hdr: &LedgerHeader, id: &AccountId| -> u32 {
            let snap = mgr.flat_snapshot_for(hdr).unwrap();
            let raw = snap
                .get(&Keylet::account(id).key.0)
                .unwrap()
                .expect("account exists");
            STObject::from_bytes(&raw)
                .unwrap()
                .get_u32(&sf::SEQUENCE)
                .unwrap()
        };

        // Ledger 3: establish USD & EUR trustlines on accounts[0..20] + hub, and issue initial IOU balances.
        let mut setup_set = TxSet::new();
        let base_s = acct_seq(&mgr_seq, &l2_seq, &accounts[0].0.account_id());
        for (pk, sk) in &accounts[0..20] {
            let ts_usd = make_trust_set(
                pk.account_id(),
                xrpl_codec::STAmount::iou_from_u64(10_000, 0, false, usd, usd_id).unwrap(),
                base_s,
            );
            setup_set.insert_raw(sign_raw(ts_usd, pk, sk).1).unwrap();
            let ts_eur = make_trust_set(
                pk.account_id(),
                xrpl_codec::STAmount::iou_from_u64(10_000, 0, false, eur, eur_id).unwrap(),
                base_s + 1,
            );
            setup_set.insert_raw(sign_raw(ts_eur, pk, sk).1).unwrap();
        }
        {
            let hub_s = acct_seq(&mgr_seq, &l2_seq, &hub_id);
            let ts_usd = make_trust_set(
                hub_id,
                xrpl_codec::STAmount::iou_from_u64(100_000, 0, false, usd, usd_id).unwrap(),
                hub_s,
            );
            setup_set
                .insert_raw(sign_raw(ts_usd, &hub_pk, &hub_sk).1)
                .unwrap();
            let ts_eur = make_trust_set(
                hub_id,
                xrpl_codec::STAmount::iou_from_u64(100_000, 0, false, eur, eur_id).unwrap(),
                hub_s + 1,
            );
            setup_set
                .insert_raw(sign_raw(ts_eur, &hub_pk, &hub_sk).1)
                .unwrap();
        }
        let usd_iss_base = acct_seq(&mgr_seq, &l2_seq, &usd_id);
        let eur_iss_base = acct_seq(&mgr_seq, &l2_seq, &eur_id);
        for (idx, (pk, _)) in accounts[0..15].iter().enumerate() {
            let dst = pk.account_id();
            let p_usd = make_iou_payment(
                usd_id,
                dst,
                xrpl_codec::STAmount::iou_from_u64(500, 0, false, usd, usd_id).unwrap(),
                usd_iss_base + idx as u32,
            );
            setup_set
                .insert_raw(sign_raw(p_usd, &usd_pk, &usd_sk).1)
                .unwrap();

            let p_eur = make_iou_payment(
                eur_id,
                dst,
                xrpl_codec::STAmount::iou_from_u64(500, 0, false, eur, eur_id).unwrap(),
                eur_iss_base + idx as u32,
            );
            setup_set
                .insert_raw(sign_raw(p_eur, &eur_pk, &eur_sk).1)
                .unwrap();
        }
        let setup_req = CloseLedgerRequest {
            parent_header: l2_seq.clone(),
            ordered_txs: canonical_tx_order(&setup_set).unwrap(),
            tx_set: setup_set,
            close_time: 110,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let l3_seq = mgr_seq.close_ledger(&setup_req).unwrap();
        let l3_par = mgr_par.close_ledger(&setup_req).unwrap();
        assert_eq!(l3_seq.hash, l3_par.hash);

        // Ledger 4: high-contention 114-tx batch spanning multiple 64-tx windows and waves:
        // - 20 multi-wave same-sender chains (accounts[20..24], 5 txs each)
        // - 20 IOU Payments (USD & EUR) from accounts[0..10] -> hub & issuers (hot trustlines)
        // - 16 hot-destination XRP Payments from accounts[24..40] -> hub
        // - 25 completely disjoint XRP Payments from accounts[25..50] -> disjoint_dsts[0..25]
        //   (accounts[25..40] use seq+1 after their hub payment, accounts[40..50] use seq+0)
        // - 12 crossing OfferCreates (USD/XRP & EUR/XRP)
        // - 10 TrustSet limit updates on accounts[10..20]
        // - 6 issuer IOU Payments (3 USD + 3 EUR) -> accounts[15..18]
        // - 5 terPRE_SEQ retry cases
        let mut tx_set = TxSet::new();

        // 1) 20 multi-wave same-sender chains (4 accounts x 5 sequential txs)
        for (pk, sk) in &accounts[20..24] {
            let s0 = acct_seq(&mgr_seq, &l3_seq, &pk.account_id());
            for offset in 0..5u32 {
                let tx = make_xrp_payment(pk.account_id(), hub_id, 500_000, s0 + offset);
                tx_set.insert_raw(sign_raw(tx, pk, sk).1).unwrap();
            }
        }

        // 2) 20 IOU Payments (USD + EUR) contending on hot hub & issuers
        for (pk, sk) in &accounts[0..10] {
            let s0 = acct_seq(&mgr_seq, &l3_seq, &pk.account_id());
            let tx_usd = make_iou_payment(
                pk.account_id(),
                hub_id,
                xrpl_codec::STAmount::iou_from_u64(10, 0, false, usd, usd_id).unwrap(),
                s0,
            );
            tx_set.insert_raw(sign_raw(tx_usd, pk, sk).1).unwrap();
            let tx_eur = make_iou_payment(
                pk.account_id(),
                hub_id,
                xrpl_codec::STAmount::iou_from_u64(10, 0, false, eur, eur_id).unwrap(),
                s0 + 1,
            );
            tx_set.insert_raw(sign_raw(tx_eur, pk, sk).1).unwrap();
        }

        // 3) 16 hot-destination XRP Payments -> hub
        for (pk, sk) in &accounts[24..40] {
            let s0 = acct_seq(&mgr_seq, &l3_seq, &pk.account_id());
            let tx = make_xrp_payment(pk.account_id(), hub_id, 1_000_000, s0);
            tx_set.insert_raw(sign_raw(tx, pk, sk).1).unwrap();
        }

        // 4) 25 disjoint-destination XRP Payments
        for (idx, (&dst, (pk, sk))) in disjoint_dsts
            .iter()
            .zip(accounts[25..50].iter())
            .enumerate()
        {
            let acct_idx = 25 + idx;
            let s0 = acct_seq(&mgr_seq, &l3_seq, &pk.account_id());
            let seq = if acct_idx < 40 { s0 + 1 } else { s0 };
            let tx = make_xrp_payment(pk.account_id(), dst, 20_000_000, seq);
            tx_set.insert_raw(sign_raw(tx, pk, sk).1).unwrap();
        }

        // 5) 12 crossing OfferCreates (USD/XRP & EUR/XRP)
        for (pk, sk) in &accounts[10..16] {
            let s0 = acct_seq(&mgr_seq, &l3_seq, &pk.account_id());
            let tx = make_offer_create(
                pk.account_id(),
                xrpl_codec::STAmount::iou_from_u64(15, 0, false, usd, usd_id).unwrap(),
                xrpl_codec::STAmount::xrp(5_000_000).unwrap(),
                s0,
            );
            tx_set.insert_raw(sign_raw(tx, pk, sk).1).unwrap();
        }
        let mut usd_s = acct_seq(&mgr_seq, &l3_seq, &usd_id);
        let mut eur_s = acct_seq(&mgr_seq, &l3_seq, &eur_id);
        for _ in 0..3 {
            let tx = make_offer_create(
                usd_id,
                xrpl_codec::STAmount::xrp(5_000_000).unwrap(),
                xrpl_codec::STAmount::iou_from_u64(15, 0, false, usd, usd_id).unwrap(),
                usd_s,
            );
            tx_set.insert_raw(sign_raw(tx, &usd_pk, &usd_sk).1).unwrap();
            usd_s += 1;

            let tx2 = make_offer_create(
                eur_id,
                xrpl_codec::STAmount::xrp(5_000_000).unwrap(),
                xrpl_codec::STAmount::iou_from_u64(15, 0, false, eur, eur_id).unwrap(),
                eur_s,
            );
            tx_set
                .insert_raw(sign_raw(tx2, &eur_pk, &eur_sk).1)
                .unwrap();
            eur_s += 1;
        }

        // 6) 10 TrustSet limit updates on accounts[10..20]
        for (offset, (pk, sk)) in accounts[10..20].iter().enumerate() {
            let s0 = acct_seq(&mgr_seq, &l3_seq, &pk.account_id());
            let seq = if offset < 6 { s0 + 1 } else { s0 };
            let tx = make_trust_set(
                pk.account_id(),
                xrpl_codec::STAmount::iou_from_u64(25_000, 0, false, usd, usd_id).unwrap(),
                seq,
            );
            tx_set.insert_raw(sign_raw(tx, pk, sk).1).unwrap();
        }

        // 7) 6 issuer IOU Payments -> accounts[15..18]
        for (pk, _) in &accounts[15..18] {
            let dst = pk.account_id();
            let p_usd = make_iou_payment(
                usd_id,
                dst,
                xrpl_codec::STAmount::iou_from_u64(50, 0, false, usd, usd_id).unwrap(),
                usd_s,
            );
            tx_set
                .insert_raw(sign_raw(p_usd, &usd_pk, &usd_sk).1)
                .unwrap();
            usd_s += 1;

            let p_eur = make_iou_payment(
                eur_id,
                dst,
                xrpl_codec::STAmount::iou_from_u64(50, 0, false, eur, eur_id).unwrap(),
                eur_s,
            );
            tx_set
                .insert_raw(sign_raw(p_eur, &eur_pk, &eur_sk).1)
                .unwrap();
            eur_s += 1;
        }

        // 8) 5 terPRE_SEQ retry cases
        for (pk, sk) in &accounts[45..50] {
            let s0 = acct_seq(&mgr_seq, &l3_seq, &pk.account_id());
            let tx = make_xrp_payment(pk.account_id(), hub_id, 100_000, s0 + 5);
            tx_set.insert_raw(sign_raw(tx, pk, sk).1).unwrap();
        }

        let ordered_txs = canonical_tx_order(&tx_set).unwrap();
        assert_eq!(ordered_txs.len(), 114);

        let req = CloseLedgerRequest {
            parent_header: l3_seq.clone(),
            tx_set,
            ordered_txs,
            close_time: 120,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };

        let (res_seq, prep_seq) = mgr_seq
            .close_ledger_deferred_with_mode(&req, false)
            .unwrap();
        let (res_par, prep_par) = mgr_par.close_ledger_deferred_with_mode(&req, true).unwrap();

        assert_eq!(res_seq.applied_txs.len(), 109);
        assert_eq!(res_seq.retried_txs.len(), 5);

        // Bit-for-bit ledger header & outcome equality
        assert_eq!(res_par.header.hash, res_seq.header.hash);
        assert_eq!(res_par.header.account_hash, res_seq.header.account_hash);
        assert_eq!(res_par.header.tx_hash, res_seq.header.tx_hash);
        assert_eq!(res_par.header.drops, res_seq.header.drops);
        assert_eq!(res_par.applied_txs, res_seq.applied_txs);
        assert_eq!(res_par.failed_txs, res_seq.failed_txs);
        assert_eq!(res_par.retried_txs, res_seq.retried_txs);

        // Bit-for-bit equality of every single tx + TxMeta blob in tx_map
        let tx_map_seq = prep_seq.expect("seq prepared").tx_map;
        let tx_map_par = prep_par.expect("par prepared").tx_map;
        let leaves_seq: Vec<([u8; 32], Vec<u8>)> =
            tx_map_seq.iter().map(|(k, v)| (*k, v.to_vec())).collect();
        let leaves_par: Vec<([u8; 32], Vec<u8>)> =
            tx_map_par.iter().map(|(k, v)| (*k, v.to_vec())).collect();
        assert_eq!(leaves_par.len(), res_seq.applied_txs.len());
        assert_eq!(leaves_par, leaves_seq);

        let _ = std::fs::remove_dir_all(dir_seq);
        let _ = std::fs::remove_dir_all(dir_par);
    }

    #[test]
    fn genesis_state_nodes_satisfy_rippled_strict_wire_minimum() {
        let mut mgr = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("genesis");
        let snap = mgr.lcl_snapshot().expect("lcl");
        let nodes = snap
            .state_map
            .get_node_fat(&xrpl_shamap::SHAMapNodeID::root(), 64, true)
            .expect("get_node_fat");
        assert!(!nodes.is_empty(), "genesis state map must not be empty");
        for (nid, wire) in &nodes {
            xrpl_shamap::DecodedNode::from_wire_bytes_strict(wire).unwrap_or_else(|e| {
                panic!(
                    "genesis AS node {:?} ({} wire bytes) failed rippled strict wire validation: {e}",
                    nid,
                    wire.len()
                )
            });
        }
        // Empty Amendments SLE must be omitted at genesis (matches rippled create_genesis_t).
        assert!(
            snap.state_map
                .try_get(Keylet::amendments().key.as_bytes())
                .unwrap()
                .is_none(),
            "empty ltAMENDMENTS SLE must not be inserted at genesis"
        );
    }

    #[test]
    fn genesis_account_id_is_deterministic_and_canonical_root() {
        let first = genesis_account_id();
        for _ in 0..8 {
            assert_eq!(genesis_account_id(), first);
        }
        assert_eq!(
            first.to_base58(),
            "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "genesis_account_id must match the canonical XRPL root account"
        );

        let mut mgr = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("genesis");
        let snap = mgr.lcl_snapshot().expect("lcl snapshot");
        let raw = snap
            .state_map
            .try_get(Keylet::account(&first).key.as_bytes())
            .expect("lookup genesis account")
            .expect("genesis account root must exist");
        let sle = STObject::from_bytes(raw).expect("decode genesis account SLE");
        assert_eq!(sle.get_account(&sf::ACCOUNT), Some(first));
        assert_eq!(
            sle.get_amount(&sf::BALANCE),
            Some(xrpl_codec::STAmount::xrp(K_MAX_NATIVE_N).unwrap())
        );
    }

    #[test]
    fn ledger_manager_online_delete_and_retention_never_prune_tip_and_keep_window_readable() {
        // 1) Bonneville + TxLedgerStore with small `online_delete = 4`:
        //    close & validate 12 ledgers (seqs 2..=13) so segment rotation/pruning runs.
        let dir = temp_dir("retention_online_delete");
        let ini = format!(
            "[node_db]\ntype = bonneville\npath = {}/nodes\nonline_delete = 4\n[database_path]\n{}/db\n",
            dir.display(),
            dir.display()
        );
        let mut cfg = ValidatorConfig::from_ini_str(&ini, &dir).unwrap();
        cfg.start_fresh = true;
        cfg.standalone = true;
        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        assert!(mgr.has_bonneville());

        let mut closed_hashes: BTreeMap<u32, Hash256> = BTreeMap::new();
        closed_hashes.insert(1, mgr.lcl_hash);

        let mut parent = mgr.lcl_snapshot().unwrap().header;
        for seq in 2..=13u32 {
            let req = CloseLedgerRequest {
                parent_header: parent.clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 100 + seq * 10,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            let hdr = mgr.close_ledger(&req).unwrap();
            assert_eq!(hdr.ledger_seq, seq);
            let h = hdr.hash256();
            mgr.mark_validated(h, seq).unwrap();
            closed_hashes.insert(seq, h);
            parent = hdr;
        }

        // Tip (seq 13) must never be pruned and must remain readable via both header/tx and flat state.
        assert_eq!(mgr.lcl_seq, 13);
        assert_eq!(mgr.validated_seq, 13);
        let tip_hash = closed_hashes[&13];
        assert_eq!(mgr.lcl_hash, tip_hash);
        let tip_snap = mgr.lcl_snapshot().expect("tip lcl_snapshot readable");
        assert_eq!(tip_snap.header.ledger_seq, 13);
        assert_eq!(tip_snap.header.hash256(), tip_hash);
        let val_snap = mgr
            .validated_snapshot()
            .expect("tip validated_snapshot readable");
        assert_eq!(val_snap.header.ledger_seq, 13);
        assert_eq!(val_snap.header.hash256(), tip_hash);

        // All ledgers within the retained `online_delete = 4` window (10..=13) must remain readable.
        for seq in 10..=13u32 {
            let expected_hash = closed_hashes[&seq];
            let (hdr, _tx_map) = mgr
                .get_header_and_tx_map_by_seq(seq)
                .unwrap()
                .unwrap_or_else(|| panic!("retained seq {seq} header/tx_map must be readable"));
            assert_eq!(hdr.ledger_seq, seq);
            assert_eq!(hdr.hash256(), expected_hash);

            let (state_hdr, state_snap) = mgr.state_snapshot_for_seq(seq).unwrap_or_else(|| {
                panic!("retained seq {seq} Bonneville snapshot must be readable")
            });
            assert_eq!(state_hdr.hash256(), expected_hash);
            assert!(state_snap
                .get(&Keylet::account(&genesis_account_id()).key.0)
                .unwrap()
                .is_some());
        }

        let _ = std::fs::remove_dir_all(dir);

        // 2) In-memory `LedgerManager` snapshot cache retention bound (`MAX_IN_MEMORY_SNAPSHOTS`):
        //    closing more than `MAX_IN_MEMORY_SNAPSHOTS` ledgers must bound RAM snapshots while
        //    never evicting the LCL or validated tip, and all ledgers remain readable from store.
        let mut mem_mgr =
            LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).unwrap();
        let total_ledgers = (MAX_IN_MEMORY_SNAPSHOTS as u32) + 6;
        let mut mem_parent = mem_mgr.lcl_snapshot().unwrap().header;
        for seq in 2..=total_ledgers {
            let req = CloseLedgerRequest {
                parent_header: mem_parent.clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 100 + seq * 10,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            let hdr = mem_mgr.close_ledger(&req).unwrap();
            let h = hdr.hash256();
            mem_mgr.mark_validated(h, seq).unwrap();
            mem_parent = hdr;
        }

        let resident = mem_mgr.resident_snapshots();
        assert!(
            resident.len() <= MAX_IN_MEMORY_SNAPSHOTS,
            "resident snapshots {} exceeded bound {}",
            resident.len(),
            MAX_IN_MEMORY_SNAPSHOTS
        );
        assert!(
            resident.contains(&mem_mgr.lcl_hash),
            "LCL tip must never be evicted from resident snapshot cache"
        );
        assert!(
            resident.contains(&mem_mgr.validated_hash),
            "validated tip must never be evicted from resident snapshot cache"
        );
        for seq in (total_ledgers - 3)..=total_ledgers {
            let snap = mem_mgr
                .get_snapshot_by_seq(seq)
                .unwrap()
                .unwrap_or_else(|| panic!("retained snapshot seq {seq} must be readable"));
            assert_eq!(snap.header.ledger_seq, seq);
        }
    }
}
