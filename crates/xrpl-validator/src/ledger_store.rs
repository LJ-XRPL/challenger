//! Deterministic Genesis Ledger 1, `FileNodeStore` persistence, `LedgerManager`,
//! and `LedgerExecutor` / `ConsensusAdaptor` backed by `xrpl-tx-engine`.

mod close;
pub(crate) use close::ExecutedLedgerClose;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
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
/// Maximum total estimated bytes across all cached candidate `TxSet`s (256 MiB).
const MAX_TX_SET_CACHE_BYTES: usize = 256 * 1024 * 1024;

fn tx_set_approx_bytes(tx_set: &TxSet) -> usize {
    tx_set.iter().fold(0usize, |acc, (_, raw)| {
        acc.saturating_add(raw.len()).saturating_add(64)
    })
}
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

fn open_flat(
    dir: &Path,
    retained_versions: Option<u32>,
) -> Result<Arc<Mutex<FlatState>>, ValidatorError> {
    let mut cfg = FlatStateConfig::new(dir);
    let ram_gib = crate::sync::detect_total_ram_gib();
    // On <= 8 GiB hosts (e.g. 8 GB Mac mini or cgroup-capped containers), use
    // `HashIndexMode::Recent`, 64-ledger retention, and a 65k RecordCache to stay
    // comfortably under ~1 GiB RSS; larger hosts scale RecordCache up to 1M entries.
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
    if let Some(n) = retained_versions {
        if !(16..=65_536).contains(&n) {
            return Err(ValidatorError::Config(format!(
                "[node_db] `retained_versions`={n} out of allowed range 16..=65536"
            )));
        }
        cfg.retention = n;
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
    // Preserve the target `header` verbatim (matching `OpenView::from_maps` on the SHAMap
    // fallback path) so read-only RPCs (`simulate`, `ripple_path_find`, `amm_info`, etc.)
    // evaluate against the requested ledger rather than a synthetic `+1` child header.
    OpenView::from_backing(
        header.clone(),
        Arc::new(BonnevilleBacking { snap }),
        SHAMap::new(SHAMapKind::TransactionNoMeta),
        rules,
        fees,
        true,
    )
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
    bonneville_validated_seq: AtomicU32,
    bonneville_live_leaf_count: AtomicUsize,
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

/// Off-loop handle that resolves a Bonneville [`xrpl_bonneville::StateSnapshot`]
/// without performing synchronous `TxLedgerStore` disk I/O or locking `Mutex<FlatState>`
/// on the consensus event loop.
pub(crate) struct DeferredBonnevilleSnapshot {
    hash: Hash256,
    expected_seq: Option<u32>,
    cached_header: Option<LedgerHeader>,
    validated: bool,
    store: Arc<dyn NodeStore>,
    flat: Arc<Mutex<FlatState>>,
}

impl DeferredBonnevilleSnapshot {
    #[must_use]
    pub(crate) fn hash(&self) -> Hash256 {
        self.hash
    }

    #[must_use]
    pub(crate) fn resolve(
        self,
    ) -> Option<(LedgerHeader, Arc<xrpl_bonneville::StateSnapshot>, bool)> {
        let mut header = if let Some(h) = self.cached_header {
            h
        } else {
            let obj = self.store.fetch(&self.hash.0).ok().flatten()?;
            if obj.object_type != NodeObjectType::HotLedger {
                return None;
            }
            let h = LedgerHeader::decode_prefixed(&obj.data, false).ok()?;
            if h.hash != self.hash.0 {
                return None;
            }
            h
        };
        if self
            .expected_seq
            .is_some_and(|seq| header.ledger_seq != seq)
        {
            return None;
        }
        header.accepted = true;
        header.validated = self.validated;
        let guard = self.flat.lock().ok()?;
        let snap = guard.snapshot_at(header.ledger_seq)?;
        if snap.root_hash() != header.account_hash {
            return None;
        }
        Some((header, snap, self.validated))
    }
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
    validated_seq: u32,
}

/// Result of attempting to switch LCL via [`LedgerManager::switch_lcl`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchLclResult {
    /// LCL switched to the requested ledger.
    Switched,
    /// Requested ledger is already the active LCL.
    AlreadyCurrent,
    /// Ledger header or executable account state is not available locally.
    MissingState,
    /// Requested sequence is already validated with a different hash.
    ConflictsWithValidated,
}

impl SwitchLclResult {
    /// Returns `true` if the requested ledger is now the active LCL.
    #[must_use]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Switched | Self::AlreadyCurrent)
    }
}

/// Staged same-sequence or rollback fork candidate awaiting explicit consensus LCL selection.
///
/// Computing the delta against Bonneville's retained state off-loop avoids overwriting the active
/// execution parent while keeping the alternate fork immediately installable if consensus
/// calls `switch_lcl` onto it.
pub(crate) struct PendingFlatFork {
    pub header: LedgerHeader,
    pub base_seq: u32,
    pub base_root: [u8; 32],
    /// When `Some(seq)`, Bonneville must be rolled back to `(seq, base_root)` before
    /// applying or replacing with `changes`.
    pub rollback_to_seq: Option<u32>,
    pub changes: Vec<([u8; 32], Option<Vec<u8>>)>,
}

/// Output of off-loop ledger persistence, ready for fast in-memory finalization.
pub(crate) struct PersistedLedger {
    pub hash: Hash256,
    pub header: LedgerHeader,
    state_map: Option<SHAMap>,
    tx_map: SHAMap,
    flat_retained: bool,
    staged_fork: Option<PendingFlatFork>,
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
            validated_seq,
        } = self;
        let hash = header.hash256();
        let mut flat_retained = state_map.is_none();
        let mut staged_fork = None;
        if needs_write {
            let started = Instant::now();
            let written = if let Some(ref smap) = state_map {
                if let Some(flat_lock) = &flat {
                    let (retained, staged) = commit_flat_locked(
                        flat_lock,
                        &header,
                        flat_parent.as_ref(),
                        smap,
                        &metrics,
                        allow_replace_latest,
                        validated_seq,
                    )?;
                    flat_retained = retained;
                    staged_fork = staged;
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
            staged_fork,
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

/// Computes the leaf delta transforming Bonneville's retained ledger `base_seq` into `target`,
/// pruning identical subtrees in `O(1)` via `slot_hash_at`.
#[allow(clippy::type_complexity)]
fn diff_flat_seq_to_shamap(
    flat: &FlatState,
    base_seq: u32,
    target: &SHAMap,
) -> Result<Vec<([u8; 32], Option<Vec<u8>>)>, ValidatorError> {
    use xrpl_shamap::SHAMapSlotView;

    let Some(base_root) = flat.root_at(base_seq) else {
        return Err(ValidatorError::Database(format!(
            "Bonneville does not retain base seq {base_seq}"
        )));
    };
    if base_root == target.root_hash() {
        return Ok(Vec::new());
    }
    let mut changes: BTreeMap<[u8; 32], Option<Vec<u8>>> = BTreeMap::new();

    fn set_nibble(path: &mut [u8; 32], depth: usize, branch: u8) {
        let byte = &mut path[depth / 2];
        if depth.is_multiple_of(2) {
            *byte = (*byte & 0x0F) | (branch << 4);
        } else {
            *byte = (*byte & 0xF0) | branch;
        }
    }

    fn collect_flat_deletes_at(
        flat: &FlatState,
        base_seq: u32,
        depth: u8,
        path: [u8; 32],
        out: &mut BTreeMap<[u8; 32], Option<Vec<u8>>>,
    ) -> Result<(), ValidatorError> {
        let Some(wire) = flat
            .node_by_id(base_seq, &NodeId { depth, path })
            .map_err(flat_err)?
        else {
            return Ok(());
        };
        if wire.last().copied() == Some(xrpl_shamap::WIRE_TYPE_ACCOUNT_STATE) && wire.len() >= 33 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&wire[wire.len() - 33..wire.len() - 1]);
            out.entry(key).or_insert(None);
            return Ok(());
        }
        for b in 0..16u8 {
            let mut child_path = path;
            set_nibble(&mut child_path, usize::from(depth), b);
            if flat
                .slot_hash_at(base_seq, depth + 1, &child_path)
                .is_some()
            {
                collect_flat_deletes_at(flat, base_seq, depth + 1, child_path, out)?;
            }
        }
        Ok(())
    }

    fn walk(
        flat: &FlatState,
        base_seq: u32,
        target: &SHAMap,
        depth: u8,
        path: [u8; 32],
        out: &mut BTreeMap<[u8; 32], Option<Vec<u8>>>,
    ) -> Result<(), ValidatorError> {
        let flat_hash = flat.slot_hash_at(base_seq, depth, &path);
        let t_slot = target.slot_at(depth, &path)?;
        match (flat_hash, t_slot) {
            (None, SHAMapSlotView::Empty) => Ok(()),
            (Some(fh), SHAMapSlotView::Unloaded { hash }) if fh == hash => Ok(()),
            (_, SHAMapSlotView::Unloaded { .. }) => Err(ValidatorError::Database(
                "pruned SHAMap subtree hash does not match Bonneville retained seq".into(),
            )),
            (Some(fh), SHAMapSlotView::Inner { hash }) if fh == hash => Ok(()),
            (Some(fh), SHAMapSlotView::Leaf { hash, .. }) if fh == hash => Ok(()),
            (None, _) => {
                target.visit_subtree_leaves(depth, &path, &mut |k, data| {
                    out.insert(k, Some(data.to_vec()));
                })?;
                Ok(())
            }
            (Some(_), t_slot) => {
                let Some(wire) = flat
                    .node_by_id(base_seq, &NodeId { depth, path })
                    .map_err(flat_err)?
                else {
                    return Ok(());
                };
                if wire.last().copied() == Some(xrpl_shamap::WIRE_TYPE_ACCOUNT_STATE)
                    && wire.len() >= 33
                {
                    let mut old_key = [0u8; 32];
                    old_key.copy_from_slice(&wire[wire.len() - 33..wire.len() - 1]);
                    match t_slot {
                        SHAMapSlotView::Empty => {
                            out.entry(old_key).or_insert(None);
                            Ok(())
                        }
                        SHAMapSlotView::Leaf { key, data, .. } => {
                            if old_key != key {
                                out.entry(old_key).or_insert(None);
                            }
                            out.insert(key, Some(data.to_vec()));
                            Ok(())
                        }
                        SHAMapSlotView::Inner { .. } => {
                            out.entry(old_key).or_insert(None);
                            target.visit_subtree_leaves(depth, &path, &mut |k, data| {
                                out.insert(k, Some(data.to_vec()));
                            })?;
                            Ok(())
                        }
                        SHAMapSlotView::Unloaded { .. } => unreachable!(),
                    }
                } else {
                    match t_slot {
                        SHAMapSlotView::Empty => {
                            collect_flat_deletes_at(flat, base_seq, depth, path, out)
                        }
                        SHAMapSlotView::Leaf { key, data, .. } => {
                            collect_flat_deletes_at(flat, base_seq, depth, path, out)?;
                            out.insert(key, Some(data.to_vec()));
                            Ok(())
                        }
                        SHAMapSlotView::Inner { .. } => {
                            for b in 0..16u8 {
                                let mut child_path = path;
                                set_nibble(&mut child_path, usize::from(depth), b);
                                walk(flat, base_seq, target, depth + 1, child_path, out)?;
                            }
                            Ok(())
                        }
                        SHAMapSlotView::Unloaded { .. } => unreachable!(),
                    }
                }
            }
        }
    }

    walk(flat, base_seq, target, 0, [0u8; 32], &mut changes)?;
    Ok(changes.into_iter().collect())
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
    _validated_seq: u32,
) -> Result<(bool, Option<PendingFlatFork>), ValidatorError> {
    let mut flat = flat_lock
        .lock()
        .map_err(|_| ValidatorError::Database("bonneville flat state lock poisoned".into()))?;
    let seq = header.ledger_seq;
    let current_seq = flat.latest_seq();
    if current_seq != 0 && seq < current_seq {
        if flat.root_at(seq) == Some(header.account_hash) {
            return Ok((true, None));
        }
        let rollback_base = flat.root_at(seq).map(|root| (seq, root)).or_else(|| {
            let parent_seq = seq.saturating_sub(1);
            (parent_seq > 0)
                .then(|| flat.root_at(parent_seq).map(|root| (parent_seq, root)))
                .flatten()
        });
        if let Some((base_seq, base_root)) = rollback_base {
            let changes = diff_flat_seq_to_shamap(&flat, base_seq, state)?;
            let staged = PendingFlatFork {
                header: header.clone(),
                base_seq,
                base_root,
                rollback_to_seq: Some(base_seq),
                changes,
            };
            tracing::debug!(
                seq,
                current_seq,
                base_seq,
                hash = %header.hash256(),
                diff_entries = staged.changes.len(),
                "staged rollback Bonneville fork candidate without evicting active tip"
            );
            return Ok((false, Some(staged)));
        }
        return Ok((false, None));
    }
    if current_seq != 0 && seq == current_seq {
        if flat.root_at(seq) == Some(header.account_hash) {
            return Ok((true, None));
        }
        if !allow_replace_latest {
            // Do NOT evict the active LCL from Bonneville on a speculative same-seq
            // acquisition. Stage the delta so `switch_lcl` can install it atomically
            // if consensus explicitly selects this alternate branch.
            let changes = flat.diff_to_shamap(state).map_err(flat_err)?;
            let staged = PendingFlatFork {
                header: header.clone(),
                base_seq: current_seq,
                base_root: flat.root_hash(),
                rollback_to_seq: None,
                changes,
            };
            tracing::debug!(
                seq,
                hash = %header.hash256(),
                diff_entries = staged.changes.len(),
                "staged same-seq Bonneville fork candidate without evicting active tip"
            );
            return Ok((false, Some(staged)));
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
            .bonneville_live_leaf_count
            .store(flat.live_leaf_count(), Ordering::Relaxed);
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
        return Ok((true, None));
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
            Some(p) if p.root_hash() == flat.root_hash() => match p.try_diff(state) {
                Ok(items) => items
                    .into_iter()
                    .map(|item| (item.key, item.new_data))
                    .collect(),
                Err(err) => {
                    tracing::debug!(
                        seq,
                        error = %err,
                        "SHAMap::try_diff failed on pruned/incomplete map; falling back to FlatState::diff_to_shamap"
                    );
                    flat.diff_to_shamap(state).map_err(flat_err)?
                }
            },
            _ => flat.diff_to_shamap(state).map_err(flat_err)?,
        };
        let contiguous_parent = current_seq.checked_add(1) == Some(seq)
            && flat
                .header_at(current_seq)
                .and_then(|raw| LedgerHeader::decode_raw(raw, false).ok())
                .is_some_and(|prev| prev.hash == header.parent_hash);
        let count = changes.len();
        match flat.apply_ledger(seq, &header_raw, &changes) {
            Ok(_) => {
                if contiguous_parent {
                    crate::rpc::niche::record_gateway_ledger_delta(
                        header.parent_hash,
                        header.hash,
                        &changes,
                    );
                }
                count
            }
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
        .bonneville_live_leaf_count
        .store(flat.live_leaf_count(), Ordering::Relaxed);
    metrics
        .bonneville_last_apply_ms
        .store(elapsed_ms, Ordering::Relaxed);
    metrics
        .bonneville_last_diff_entries
        .store(diff_count, Ordering::Relaxed);
    Ok((true, None))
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

const MAX_VERIFIED_SIG_CACHE: usize = 16_384;

/// Bounded FIFO cache of `(tx_id, rules_fingerprint)` pairs whose stateless cryptographic
/// signatures were already verified during P2P/RPC ingest, avoiding redundant verification
/// at consensus ledger close.
pub(crate) struct VerifiedSigCache {
    set: HashSet<(Hash256, u64)>,
    order: VecDeque<(Hash256, u64)>,
    max_entries: usize,
}

impl Default for VerifiedSigCache {
    fn default() -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
            max_entries: MAX_VERIFIED_SIG_CACHE,
        }
    }
}

impl VerifiedSigCache {
    pub(crate) fn set_max_entries(&mut self, cap: usize) {
        self.max_entries = cap.max(1);
        while self.order.len() > self.max_entries {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
    }

    pub(crate) fn insert(&mut self, tx_id: Hash256, rules_fp: u64) {
        let key = (tx_id, rules_fp);
        if self.set.insert(key) {
            self.order.push_back(key);
            while self.order.len() > self.max_entries {
                if let Some(old) = self.order.pop_front() {
                    self.set.remove(&old);
                }
            }
        }
    }

    pub(crate) fn contains(&self, tx_id: Hash256, rules_fp: u64) -> bool {
        self.set.contains(&(tx_id, rules_fp))
    }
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
    /// Staged same-sequence Bonneville fork deltas awaiting explicit `switch_lcl`.
    staged_flat_forks: HashMap<Hash256, PendingFlatFork>,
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
    validated_ranges: Vec<(u32, u32)>,
    deferred_retired_seqs: Vec<u32>,
    validated_hashes: HashSet<Hash256>,
    lcl_hash: Hash256,
    lcl_seq: u32,
    validated_hash: Hash256,
    validated_seq: u32,
    /// Atomic mirror of the highest validated ledger sequence, shared with off-loop
    /// `CloseLedgerJob` workers so a slow close can never roll back across a newly
    /// validated ledger under the Bonneville flat-state lock.
    validated_tip_seq: Arc<AtomicU32>,
    durable_validated_hash: Hash256,
    durable_validated_seq: u32,
    amendment_table: AmendmentTable,
    fees: FeeSettings,
    network_id: Option<u32>,
    tx_sets_cache: HashMap<Hash256, TxSet>,
    tx_sets_order: VecDeque<(Hash256, usize)>,
    tx_sets_bytes: usize,
    tx_sets_max_bytes: usize,
    pinned_tx_sets: HashSet<Hash256>,
    tx_set_node_cache: SHAMapNodeCache,
    validated_meta_path: Option<PathBuf>,
    store_metrics: Arc<StorageMetrics>,
    verified_sigs: Arc<Mutex<VerifiedSigCache>>,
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
                Some(open_flat(db_dir, cfg.node_db.retained_versions)?),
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
            let flat = open_flat(db_dir, cfg.node_db.retained_versions)?;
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
                    staged_flat_forks: HashMap::new(),
                    pending_persist: HashMap::new(),
                    pending_flat_persist: HashSet::new(),
                    deferred_validated_tip: None,
                    seq_to_hash: BTreeMap::new(),
                    validated_seqs: BTreeSet::new(),
                    validated_ranges: Vec::new(),
                    deferred_retired_seqs: Vec::new(),
                    validated_hashes: HashSet::new(),
                    lcl_hash: Hash256::ZERO,
                    lcl_seq: 0,
                    validated_hash: Hash256::ZERO,
                    validated_seq: 0,
                    validated_tip_seq: Arc::new(AtomicU32::new(0)),
                    durable_validated_hash: Hash256::ZERO,
                    durable_validated_seq: 0,
                    amendment_table,
                    fees: cfg.fees,
                    network_id: cfg.network_id,
                    tx_sets_cache: HashMap::new(),
                    tx_sets_order: VecDeque::new(),
                    tx_sets_bytes: 0,
                    tx_sets_max_bytes: MAX_TX_SET_CACHE_BYTES,
                    pinned_tx_sets: HashSet::new(),
                    tx_set_node_cache: SHAMapNodeCache::new(SHAMapKind::TransactionNoMeta, 8_192),
                    validated_meta_path,
                    store_metrics: Arc::new(StorageMetrics::default()),
                    verified_sigs: Arc::new(Mutex::new(VerifiedSigCache::default())),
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
        store_metrics
            .bonneville_validated_seq
            .store(1, Ordering::Release);
        let flat_retained = if let Some(flat_lock) = &flat {
            commit_flat_locked(
                flat_lock,
                &header,
                None,
                &state_map,
                &store_metrics,
                true,
                0,
            )?
            .0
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
            staged_flat_forks: HashMap::new(),
            pending_persist: HashMap::new(),
            pending_flat_persist: HashSet::new(),
            deferred_validated_tip: None,
            seq_to_hash: BTreeMap::new(),
            validated_seqs: BTreeSet::new(),
            validated_ranges: Vec::new(),
            deferred_retired_seqs: Vec::new(),
            validated_hashes: HashSet::new(),
            lcl_hash,
            lcl_seq: 1,
            validated_hash: lcl_hash,
            validated_seq: 1,
            validated_tip_seq: Arc::new(AtomicU32::new(1)),
            durable_validated_hash: lcl_hash,
            durable_validated_seq: 1,
            amendment_table,
            fees,
            network_id,
            tx_sets_cache: HashMap::new(),
            tx_sets_order: VecDeque::new(),
            tx_sets_bytes: 0,
            tx_sets_max_bytes: MAX_TX_SET_CACHE_BYTES,
            pinned_tx_sets: HashSet::new(),
            tx_set_node_cache: SHAMapNodeCache::new(SHAMapKind::TransactionNoMeta, 8_192),
            validated_meta_path,
            store_metrics,
            verified_sigs: Arc::new(Mutex::new(VerifiedSigCache::default())),
        };
        mgr.record_validated(1, lcl_hash);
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
                store_metrics
                    .bonneville_live_leaf_count
                    .store(g.live_leaf_count(), Ordering::Relaxed);
                store_metrics
                    .bonneville_validated_seq
                    .store(max_seq, Ordering::Release);
            }
        } else {
            store_metrics
                .bonneville_validated_seq
                .store(max_seq, Ordering::Release);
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
            staged_flat_forks: HashMap::new(),
            pending_persist: HashMap::new(),
            pending_flat_persist: HashSet::new(),
            deferred_validated_tip: None,
            validated_hashes: validated_seqs
                .iter()
                .filter_map(|seq| seq_to_hash.get(seq).copied())
                .collect(),
            validated_ranges: build_validated_ranges(&validated_seqs),
            deferred_retired_seqs: Vec::new(),
            seq_to_hash,
            validated_seqs,
            lcl_hash: max_hash,
            lcl_seq: max_seq,
            validated_hash: max_hash,
            validated_seq: max_seq,
            validated_tip_seq: Arc::new(AtomicU32::new(max_seq)),
            durable_validated_hash: max_hash,
            durable_validated_seq: max_seq,
            amendment_table: amendment_table.clone(),
            fees,
            network_id,
            tx_sets_cache: HashMap::new(),
            tx_sets_order: VecDeque::new(),
            tx_sets_bytes: 0,
            tx_sets_max_bytes: MAX_TX_SET_CACHE_BYTES,
            pinned_tx_sets: HashSet::new(),
            tx_set_node_cache: SHAMapNodeCache::new(SHAMapKind::TransactionNoMeta, 8_192),
            validated_meta_path,
            store_metrics,
            verified_sigs: Arc::new(Mutex::new(VerifiedSigCache::default())),
        };
        if let Some(snap) = full_snap {
            mgr.cache_snapshot(max_hash, snap);
        } else {
            mgr.cache_flat_tx(max_hash, header, tx_map);
        }
        Ok(mgr)
    }

    /// Records that `tx_id`'s stateless cryptographic signature has already been verified
    /// under `rules` (e.g., during P2P or RPC open-ledger admission), allowing consensus
    /// ledger close to skip redundant re-verification for the same `(tx_id, rules)`.
    pub(crate) fn record_verified_sig(&self, tx_id: Hash256, rules: &Rules) {
        if let Ok(mut cache) = self.verified_sigs.lock() {
            cache.insert(tx_id, rules.fingerprint());
        }
    }

    pub(crate) fn is_sig_verified(&self, tx_id: &Hash256, rules: &Rules) -> bool {
        self.verified_sigs
            .lock()
            .is_ok_and(|cache| cache.contains(*tx_id, rules.fingerprint()))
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
        if tx_map.root_hash() != header.tx_hash {
            return;
        }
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

    /// Non-blocking variant of [`Self::state_snapshots_for_entries`] for the consensus event loop.
    /// Uses `try_lock()` on `Mutex<FlatState>` so `publish_validated_tip()` itself does not block
    /// behind background Bonneville compaction or off-loop ledger commits.
    ///
    /// Returns `None` when `flat_lock` is currently contended, allowing the caller to preserve
    /// previously published snapshots and schedule a non-blocking retry on `on_tick`.
    #[must_use]
    #[allow(clippy::type_complexity)]
    pub fn state_snapshots_for_entries_try(
        &self,
        entries: &[(u32, Hash256)],
    ) -> Option<Vec<Option<(LedgerHeader, Arc<xrpl_bonneville::StateSnapshot>)>>> {
        if entries.is_empty() {
            return Some(Vec::new());
        }
        let Some(flat_lock) = self.flat.as_ref() else {
            return Some(vec![None; entries.len()]);
        };
        let seqs: Vec<u32> = entries.iter().map(|&(seq, _)| seq).collect();
        let snaps = match flat_lock.try_lock() {
            Ok(guard) => guard.snapshots_at(&seqs),
            Err(std::sync::TryLockError::WouldBlock) => return None,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                tracing::error!("Bonneville flat_lock poisoned during non-blocking snapshot try");
                return Some(vec![None; entries.len()]);
            }
        };
        Some(self.decode_snapshot_entries(entries, snaps))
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
        self.decode_snapshot_entries(entries, snaps)
    }

    fn decode_snapshot_entries(
        &self,
        entries: &[(u32, Hash256)],
        snaps: Vec<Option<Arc<xrpl_bonneville::StateSnapshot>>>,
    ) -> Vec<Option<(LedgerHeader, Arc<xrpl_bonneville::StateSnapshot>)>> {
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

    /// Returns a lazy off-loop handle that resolves the ledger header (from RAM cache or
    /// `TxLedgerStore`) and acquires `Mutex<FlatState>` strictly off the consensus event loop.
    #[must_use]
    pub(crate) fn deferred_state_snapshot_for_hash(
        &self,
        hash: Hash256,
        expected_seq: Option<u32>,
        validated: bool,
    ) -> Option<DeferredBonnevilleSnapshot> {
        let flat = self.flat.as_ref().map(Arc::clone)?;
        let cached_header = self
            .snapshots_by_hash
            .get(&hash)
            .or_else(|| self.pending_persist.get(&hash))
            .map(|s| s.header.clone())
            .or_else(|| self.flat_tx_cache.get(&hash).map(|(h, _)| h.clone()));
        Some(DeferredBonnevilleSnapshot {
            hash,
            expected_seq,
            cached_header,
            validated,
            store: Arc::clone(&self.store),
            flat,
        })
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

    /// Returns validated `(seq, hash)` entries within `[min_seq, max_seq]` in ascending order.
    #[must_use]
    pub(crate) fn validated_hashes_in_range(
        &self,
        min_seq: u32,
        max_seq: u32,
    ) -> Vec<(u32, Hash256)> {
        if min_seq > max_seq {
            return Vec::new();
        }
        self.validated_seqs
            .range(min_seq..=max_seq)
            .filter_map(|&seq| self.seq_to_hash.get(&seq).map(|&h| (seq, h)))
            .collect()
    }

    /// Returns `true` if `hash` is a known validated ledger hash (O(1) lookup).
    #[must_use]
    pub(crate) fn is_known_validated_hash(&self, hash: &Hash256) -> bool {
        self.validated_hashes.contains(hash)
    }

    /// Returns any validated `(hash, header, tx_map)` still awaiting async disk persistence.
    pub(crate) fn pending_persist_validated_pairs(&self) -> Vec<(Hash256, LedgerHeader, SHAMap)> {
        let mut out: Vec<(Hash256, LedgerHeader, SHAMap)> = self
            .pending_persist
            .iter()
            .filter(|(hash, snap)| self.is_hash_validated(snap.header.ledger_seq, hash))
            .map(|(hash, snap)| {
                let mut hdr = snap.header.clone();
                hdr.accepted = true;
                hdr.validated = true;
                (*hash, hdr, snap.tx_map.clone())
            })
            .collect();
        for hash in &self.pending_flat_persist {
            if self.pending_persist.contains_key(hash) {
                continue;
            }
            if let Some((hdr, tx_map)) = self.flat_tx_cache.get(hash) {
                if self.is_hash_validated(hdr.ledger_seq, hash) {
                    let mut hdr = hdr.clone();
                    hdr.accepted = true;
                    hdr.validated = true;
                    out.push((*hash, hdr, tx_map.clone()));
                }
            }
        }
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

    /// Returns `(LedgerHeader, tx_map)` if already cached in memory without performing disk I/O.
    pub(crate) fn get_cached_header_and_tx_map(
        &self,
        hash: &Hash256,
    ) -> Option<(LedgerHeader, SHAMap)> {
        let mut pair = if let Some(snap) = self
            .snapshots_by_hash
            .get(hash)
            .or_else(|| self.pending_persist.get(hash))
        {
            (snap.header.clone(), snap.tx_map.clone())
        } else if let Some((hdr, tx_map)) = self.flat_tx_cache.get(hash) {
            (hdr.clone(), tx_map.clone())
        } else {
            return None;
        };
        pair.0.accepted = true;
        pair.0.validated = self.is_hash_validated(pair.0.ledger_seq, hash);
        Some(pair)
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
            let Some(loaded) = (match load_ledger_header_and_tx_map(self.store.as_ref(), &hash.0) {
                Ok(v) => v,
                Err(xrpl_nodestore::NodeStoreError::MissingNode { .. }) => None,
                Err(e) => return Err(e.into()),
            }) else {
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

    /// Returns the amendment [`Rules`] active inside a Bonneville [`xrpl_bonneville::StateSnapshot`].
    pub fn rules_for_state_snapshot(snap: &xrpl_bonneville::StateSnapshot) -> Option<Rules> {
        let bytes = match snap.get(Keylet::amendments().key.as_bytes()).ok()? {
            Some(b) => b,
            None => {
                return Some(Rules::from_ids(
                    xrpl_tx_engine::amendments::retired_amendment_ids(),
                ));
            }
        };
        let sle = xrpl_codec::deserialize(&bytes).ok()?;
        let mut ids = read_enabled_amendments(&sle);
        ids.extend(xrpl_tx_engine::amendments::retired_amendment_ids());
        Some(Rules::from_ids(ids))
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
        // Publish the validated sequence floor BEFORE touching Bonneville so any concurrent
        // off-loop `CloseLedgerJob` sees the new validated tip under the flat-state lock.
        if ledger_seq > self.validated_seq {
            self.validated_tip_seq
                .fetch_max(ledger_seq, Ordering::AcqRel);
        }
        // If this validated ledger was staged as a same-seq Bonneville fork candidate,
        // install it into Bonneville, check retention, and advance `bonneville_validated_seq`
        // under ONE `flat.lock()` hold so no racing `CloseLedgerJob` can observe the installed
        // state with a stale watermark and roll it back.
        let (_, missing_flat_state) =
            self.install_staged_fork_inner(ledger_hash, ledger_seq, Some(&tip_header));

        let is_new_tip = ledger_seq >= self.validated_seq;
        if is_new_tip {
            let changed = ledger_seq != self.validated_seq || ledger_hash != self.validated_hash;
            if changed {
                if self.pending_persist.contains_key(&ledger_hash)
                    || self.pending_flat_persist.contains(&ledger_hash)
                    || missing_flat_state
                {
                    // Wait until the off-loop writer persists this closed ledger to NodeStore
                    // (and Bonneville retains its state) before updating validated.dat on disk.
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
                self.validated_tip_seq.store(ledger_seq, Ordering::Release);
                self.validated_hash = ledger_hash;
            }
        }

        self.record_validated(ledger_seq, ledger_hash);
        if let Some(snap) = self.snapshots_by_hash.get_mut(&ledger_hash) {
            snap.header.accepted = true;
            snap.header.validated = true;
        }
        if let Some((hdr, _)) = self.flat_tx_cache.get_mut(&ledger_hash) {
            hdr.accepted = true;
            hdr.validated = true;
        }

        if !missing_flat_state && (ledger_hash == self.lcl_hash || ledger_seq > self.lcl_seq) {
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
            if let Some(tx_store) = &self.tx_store {
                if !tx_store.contains(&cur_hash.0)?
                    && !self.pending_persist.contains_key(&cur_hash)
                    && !self.pending_flat_persist.contains(&cur_hash)
                {
                    break;
                }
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

            self.record_validated(hdr_seq, cur_hash);
            cur_seq = hdr_seq;
            cur_hash = Hash256(parent_hash);
        }

        self.prune_retired_tx_store_seqs();

        if is_new_tip && !missing_flat_state {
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

    /// Persists a verified state-only `CHSNAP01` snapshot (`header` + `state_map`) into
    /// Bonneville `FlatState` and `NodeStore` without requiring historical `tx_map` nodes
    /// when `header.tx_hash` is non-zero.
    pub fn import_state_snapshot(
        &mut self,
        mut header: LedgerHeader,
        mut state_map: SHAMap,
    ) -> Result<(), ValidatorError> {
        state_map.set_immutable();
        let recomputed = state_map.root_hash();
        if recomputed != header.account_hash {
            return Err(ValidatorError::Database(format!(
                "snapshot state_map root mismatch: got {}, expected {}",
                hex::encode_upper(recomputed),
                hex::encode_upper(header.account_hash),
            )));
        }
        let hash = header.hash256();
        let seq = header.ledger_seq;
        header.accepted = true;
        let mut empty_tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        empty_tx_map.set_immutable();

        let flat_retained = if let Some(flat_lock) = &self.flat {
            let validated_seq = self.validated_seqs.iter().next_back().copied().unwrap_or(0);
            commit_flat_locked(
                flat_lock,
                &header,
                None,
                &state_map,
                &self.store_metrics,
                true,
                validated_seq,
            )?
            .0
        } else {
            false
        };
        if header.tx_hash == [0u8; 32] {
            if flat_retained {
                save_ledger_header_and_tx_map(self.store.as_ref(), &header, &empty_tx_map)?;
            } else {
                save_ledger(self.store.as_ref(), &header, &state_map, &empty_tx_map)?;
            }
        } else {
            if !flat_retained {
                return Err(ValidatorError::Database(
                    "state-only snapshot with non-zero tx_hash requires Bonneville FlatState"
                        .to_owned(),
                ));
            }
            self.store
                .store_batch(&[xrpl_nodestore::NodeObject::from_ledger_header(&header)])?;
            self.store.record_ledger_seq(seq, header.hash)?;
        }
        self.store.sync()?;
        self.prune_retired_tx_store_seqs();

        self.seq_to_hash.insert(seq, hash);
        if flat_retained {
            if header.tx_hash == [0u8; 32] {
                self.cache_flat_tx(hash, header, empty_tx_map);
            }
        } else {
            self.cache_snapshot(
                hash,
                LedgerSnapshot {
                    header,
                    state_map,
                    tx_map: empty_tx_map,
                },
            );
        }
        Ok(())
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
        let has_exec = self.has_executable_ledger(&hash);
        let needs_write = !has_exec || (!already_validated && !already_stored);
        let flat_parent = if needs_write {
            self.flat_parent_state(&header, base.as_ref())
        } else {
            None
        };

        let validated_seq = self.validated_seqs.iter().next_back().copied().unwrap_or(0);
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
            allow_replace_latest: false,
            validated_seq,
        })
    }

    /// Flushes `deferred_validated_tip` to `validated.dat` once both persistence and
    /// Bonneville account state are present for the deferred tip.
    fn flush_deferred_validated_tip(&mut self) -> Result<(), ValidatorError> {
        let Some((seq, tip_hash)) = self.deferred_validated_tip else {
            return Ok(());
        };
        let flat_ok = self.flat.is_none()
            || self
                .get_header(&tip_hash)
                .is_some_and(|hdr| self.flat_retains_header(&hdr));
        if flat_ok
            && !self.pending_persist.contains_key(&tip_hash)
            && !self.pending_flat_persist.contains(&tip_hash)
        {
            if let Some(path) = &self.validated_meta_path {
                write_validated_tip(path, seq, tip_hash)?;
            }
            self.durable_validated_seq = seq;
            self.durable_validated_hash = tip_hash;
            self.deferred_validated_tip = None;
            if let Some(hdr) = self.get_header(&tip_hash) {
                if let Err(err) = self.sync_amendments_and_fees_for(&hdr) {
                    tracing::warn!(
                        %tip_hash,
                        seq,
                        %err,
                        "flush_deferred_validated_tip failed to sync amendments/fees"
                    );
                }
            }
        }
        Ok(())
    }

    /// Sets the maximum entries retained in `VerifiedSigCache` (default `16_384` for Mainnet;
    /// callers in sub-second high-TPS mode can raise this to `131_072`).
    pub(crate) fn set_verified_sig_cache_cap(&self, cap: usize) {
        if let Ok(mut cache) = self.verified_sigs.lock() {
            cache.set_max_entries(cap);
        }
    }

    /// Marks a locally closed ledger as persisted by `ledger-writer`, releasing its
    /// `pending_persist` pin and flushing any deferred `validated.dat` update.
    pub(crate) fn mark_closed_persisted(&mut self, hash: Hash256) -> Result<(), ValidatorError> {
        self.pending_persist.remove(&hash);
        self.pending_flat_persist.remove(&hash);
        self.flush_deferred_validated_tip()?;
        self.prune_retired_tx_store_seqs();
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
            staged_fork,
            already_validated,
        } = persisted;
        let seq = header.ledger_seq;

        let staged_fork = staged_fork
            .filter(|fork| !self.fork_conflicts_with_validated(seq, &hash, fork.rollback_to_seq));

        if let Some(fork) = staged_fork {
            self.staged_flat_forks
                .retain(|_, f| f.header.ledger_seq >= self.lcl_seq.saturating_sub(16));
            if self.staged_flat_forks.len() >= 32 {
                if let Some(oldest_k) = self
                    .staged_flat_forks
                    .iter()
                    .min_by_key(|(_, f)| f.header.ledger_seq)
                    .map(|(k, _)| *k)
                {
                    self.staged_flat_forks.remove(&oldest_k);
                }
            }
            self.staged_flat_forks.insert(hash, fork);
            if seq >= self.lcl_seq.saturating_sub(ACQUIRED_TIP_CACHE_WINDOW) {
                self.cache_flat_tx(hash, header, tx_map);
            }
            if state_map.is_some() {
                drop(state_map);
                trim_allocator();
            }
        } else if flat_retained {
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
        self.flush_deferred_validated_tip()?;
        self.prune_retired_tx_store_seqs();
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

    /// Returns `true` if staging or installing a fork at `(fork_seq, fork_hash)` with optional
    /// `rollback_seq` would overwrite or roll back strictly below a validated ledger.
    fn fork_conflicts_with_validated(
        &self,
        fork_seq: u32,
        fork_hash: &Hash256,
        rollback_seq: Option<u32>,
    ) -> bool {
        if self.validated_seqs.contains(&fork_seq)
            && self.seq_to_hash.get(&fork_seq) != Some(fork_hash)
        {
            return true;
        }
        let Some(rollback_seq) = rollback_seq else {
            return false;
        };
        self.validated_seqs
            .range((
                std::ops::Bound::Excluded(rollback_seq),
                std::ops::Bound::Unbounded,
            ))
            .any(|&vseq| vseq != fork_seq)
    }

    /// Installs a staged same-sequence or rollback Bonneville fork candidate if its base
    /// still matches Bonneville's retained state. Invalidates obsolete staged candidates
    /// and flushes any deferred validated tip after installation.
    fn install_staged_fork(&mut self, hash: Hash256, seq: u32) -> bool {
        self.install_staged_fork_inner(hash, seq, None).0
    }

    /// Atomically (under a single `flat.lock()` critical section) installs any matching staged
    /// Bonneville fork for `(hash, seq)` and, when `validate_header` is `Some`, checks whether
    /// Bonneville retains that header and raises `bonneville_validated_seq` before releasing the
    /// lock. Returns `(installed_fork, missing_flat_state)`.
    fn install_staged_fork_inner(
        &mut self,
        hash: Hash256,
        seq: u32,
        validate_header: Option<&LedgerHeader>,
    ) -> (bool, bool) {
        let fork = self.staged_flat_forks.remove(&hash).filter(|fork| {
            if fork.header.ledger_seq != seq {
                return false;
            }
            if self.fork_conflicts_with_validated(seq, &hash, fork.rollback_to_seq) {
                tracing::warn!(
                    %hash,
                    seq,
                    rollback_seq = ?fork.rollback_to_seq,
                    "refusing staged Bonneville fork conflicting with validated sequence"
                );
                return false;
            }
            true
        });

        let Some(flat_lock) = self.flat.clone() else {
            if validate_header.is_some() {
                self.store_metrics
                    .bonneville_validated_seq
                    .fetch_max(seq, Ordering::AcqRel);
            }
            return (false, false);
        };

        // Fast path for non-validation callers (e.g. `switch_lcl`) when no staged fork exists.
        if fork.is_none() && validate_header.is_none() {
            return (false, false);
        }

        let Ok(mut flat) = flat_lock.lock() else {
            return (false, validate_header.is_some());
        };

        enum ForkOutcome {
            None,
            Installed {
                new_root: [u8; 32],
                rollback_to: Option<u32>,
                count: usize,
                elapsed_ms: u64,
            },
            FailedAfterRollback {
                actual_seq: u32,
                actual_hdr: Option<LedgerHeader>,
                err: String,
            },
            Failed {
                err: String,
            },
        }

        let outcome = if let Some(fork) = fork {
            let matches_base = if let Some(rollback_seq) = fork.rollback_to_seq {
                flat.latest_seq() >= rollback_seq
                    && flat.root_at(rollback_seq) == Some(fork.base_root)
            } else {
                flat.latest_seq() == fork.base_seq && flat.root_hash() == fork.base_root
            };
            if !matches_base {
                ForkOutcome::None
            } else {
                let started = Instant::now();
                let mut rolled_back = false;
                let mut rollback_failed = false;
                if let Some(rollback_seq) = fork.rollback_to_seq {
                    if flat.latest_seq() > rollback_seq {
                        if let Err(err) = flat.rollback_to_seq(rollback_seq, fork.base_root) {
                            tracing::warn!(
                                %hash,
                                seq,
                                rollback_seq,
                                %err,
                                "failed to roll back Bonneville for staged fork"
                            );
                            rollback_failed = true;
                        } else {
                            rolled_back = true;
                        }
                    }
                }
                if rollback_failed {
                    ForkOutcome::None
                } else {
                    let header_raw = fork.header.encode_raw(false);
                    let count = fork.changes.len();
                    let install_res = if flat.latest_seq() == seq {
                        flat.replace_latest_ledger(seq, &header_raw, &fork.changes)
                    } else {
                        flat.apply_ledger(seq, &header_raw, &fork.changes)
                    };
                    match install_res {
                        Ok(_) => ForkOutcome::Installed {
                            new_root: flat.root_hash(),
                            rollback_to: fork.rollback_to_seq,
                            count,
                            elapsed_ms: u64::try_from(started.elapsed().as_millis())
                                .unwrap_or(u64::MAX),
                        },
                        Err(err) => {
                            if rolled_back {
                                let actual_seq = flat.latest_seq();
                                let actual_hdr = (actual_seq > 0)
                                    .then(|| flat.header_at(actual_seq))
                                    .flatten()
                                    .and_then(|raw| LedgerHeader::decode_raw(raw, false).ok());
                                ForkOutcome::FailedAfterRollback {
                                    actual_seq,
                                    actual_hdr,
                                    err: err.to_string(),
                                }
                            } else {
                                ForkOutcome::Failed {
                                    err: err.to_string(),
                                }
                            }
                        }
                    }
                }
            }
        } else {
            ForkOutcome::None
        };

        let missing_flat_state = if let Some(tip_header) = validate_header {
            let missing = flat.root_at(tip_header.ledger_seq) != Some(tip_header.account_hash);
            self.store_metrics
                .bonneville_validated_seq
                .fetch_max(seq, Ordering::AcqRel);
            missing
        } else {
            false
        };

        self.store_metrics
            .bonneville_live_leaf_count
            .store(flat.live_leaf_count(), Ordering::Relaxed);
        drop(flat);

        let installed = match outcome {
            ForkOutcome::None => false,
            ForkOutcome::Installed {
                new_root,
                rollback_to,
                count,
                elapsed_ms,
            } => {
                self.store_metrics
                    .bonneville_latest_seq
                    .store(seq, Ordering::Relaxed);
                self.store_metrics
                    .bonneville_last_apply_ms
                    .store(elapsed_ms, Ordering::Relaxed);
                self.store_metrics
                    .bonneville_last_diff_entries
                    .store(count, Ordering::Relaxed);
                self.staged_flat_forks
                    .retain(|_, f| f.base_seq == seq && f.base_root == new_root);
                if let Err(err) = self.flush_deferred_validated_tip() {
                    tracing::warn!(
                        %hash,
                        seq,
                        %err,
                        "failed to flush deferred validated tip after installing staged fork"
                    );
                }
                tracing::info!(
                    %hash,
                    seq,
                    ?rollback_to,
                    diff_entries = count,
                    elapsed_ms,
                    "installed staged Bonneville fork"
                );
                true
            }
            ForkOutcome::FailedAfterRollback {
                actual_seq,
                actual_hdr,
                err,
            } => {
                self.store_metrics
                    .bonneville_latest_seq
                    .store(actual_seq, Ordering::Relaxed);
                self.staged_flat_forks.clear();
                if let Some(hdr) = actual_hdr {
                    let actual_hash = hdr.hash256();
                    self.lcl_seq = actual_seq;
                    self.lcl_hash = actual_hash;
                    self.seq_to_hash
                        .retain(|&s, _| s <= actual_seq || self.validated_seqs.contains(&s));
                    if !self.validated_seqs.contains(&actual_seq) {
                        self.seq_to_hash.insert(actual_seq, actual_hash);
                    }
                    if let Err(sync_err) = self.sync_amendments_and_fees_for(&hdr) {
                        tracing::warn!(
                            %actual_hash,
                            actual_seq,
                            %sync_err,
                            "failed to sync amendments/fees after post-rollback LCL resync"
                        );
                    }
                    tracing::error!(
                        %hash,
                        seq,
                        actual_seq,
                        %actual_hash,
                        %err,
                        "staged Bonneville fork install failed after rollback; resynced LCL to post-rollback tip"
                    );
                } else {
                    self.seq_to_hash
                        .retain(|&s, _| s <= actual_seq || self.validated_seqs.contains(&s));
                    self.lcl_seq = actual_seq;
                    self.lcl_hash = self.seq_to_hash.get(&actual_seq).copied().unwrap_or(
                        if self.validated_seq == actual_seq {
                            self.validated_hash
                        } else {
                            Hash256::ZERO
                        },
                    );
                    tracing::error!(
                        %hash,
                        seq,
                        actual_seq,
                        lcl_hash = %self.lcl_hash,
                        %err,
                        "staged Bonneville fork install failed after rollback; unable to decode post-rollback header, resynced LCL metadata"
                    );
                }
                false
            }
            ForkOutcome::Failed { err } => {
                tracing::warn!(
                    %hash,
                    seq,
                    %err,
                    "failed to install staged Bonneville fork"
                );
                false
            }
        };

        (installed, missing_flat_state)
    }

    /// Returns `true` if `hash` has executable account state available locally
    /// (retained in Bonneville, staged as an installable fork delta against the current
    /// Bonneville tip, resident as a complete `SHAMap`, or backed by non-Bonneville `NodeStore`).
    #[must_use]
    pub fn has_executable_ledger(&self, hash: &Hash256) -> bool {
        let Some(hdr) = self.get_header(hash) else {
            return false;
        };
        if self.flat_retains_header(&hdr) {
            return true;
        }
        if let Some(fork) = self.staged_flat_forks.get(hash) {
            if !self.fork_conflicts_with_validated(hdr.ledger_seq, hash, fork.rollback_to_seq) {
                if let Some(flat_lock) = &self.flat {
                    if let Ok(flat) = flat_lock.lock() {
                        let base_ok = if let Some(rollback_seq) = fork.rollback_to_seq {
                            flat.latest_seq() >= rollback_seq
                                && flat.root_at(rollback_seq) == Some(fork.base_root)
                        } else {
                            flat.latest_seq() == fork.base_seq && flat.root_hash() == fork.base_root
                        };
                        if base_ok {
                            return true;
                        }
                    }
                }
            }
        }
        if self.snapshots_by_hash.get(hash).is_some_and(|s| {
            s.state_map.is_complete() && s.state_map.root_hash() == hdr.account_hash
        }) {
            return true;
        }
        if self.flat.is_none() {
            return self.store.contains(&hdr.account_hash).unwrap_or(false);
        }
        false
    }

    /// Switches LCL to an already-acquired preferred ledger (`SwitchedLedger`).
    pub fn switch_lcl(&mut self, hash: Hash256, seq: u32) -> SwitchLclResult {
        if self.validated_seqs.contains(&seq) && self.seq_to_hash.get(&seq) != Some(&hash) {
            tracing::warn!(
                %hash,
                seq,
                "refusing switch_lcl onto conflicting branch at already-validated seq"
            );
            return SwitchLclResult::ConflictsWithValidated;
        }
        if self.lcl_hash == hash && self.lcl_seq == seq && self.has_executable_ledger(&hash) {
            return SwitchLclResult::AlreadyCurrent;
        }
        self.install_staged_fork(hash, seq);
        if !self.has_executable_ledger(&hash) {
            tracing::warn!(
                %hash,
                seq,
                "refusing switch_lcl onto ledger without executable account state"
            );
            return SwitchLclResult::MissingState;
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
        SwitchLclResult::Switched
    }

    /// Replaces the set of pinned `TxSet` hashes protected from FIFO eviction in `tx_sets_cache`.
    pub fn set_pinned_tx_sets(&mut self, pins: impl IntoIterator<Item = Hash256>) {
        self.pinned_tx_sets.clear();
        self.pinned_tx_sets.extend(pins);
    }

    /// Pins a single `TxSet` hash so FIFO eviction in `tx_sets_cache` skips it.
    /// Capped at 8 active-round pins so pinned sets cannot boundlessly overflow the cache.
    pub fn pin_tx_set(&mut self, id: Hash256) {
        if self.pinned_tx_sets.len() >= 8 && !self.pinned_tx_sets.contains(&id) {
            self.pinned_tx_sets.clear();
        }
        self.pinned_tx_sets.insert(id);
    }

    /// Caches a candidate `TxSet` for serving `TMGetLedger(LiTsCandidate)` and indexes its
    /// subtrees into the `O(1)` content-addressed node cache for local grafting.
    pub fn insert_tx_set(&mut self, tx_set: TxSet) {
        let id = tx_set.id();
        if self.tx_sets_cache.contains_key(&id) {
            self.tx_set_node_cache.index_map(tx_set.shamap());
            return;
        }
        let approx_bytes = tx_set_approx_bytes(&tx_set);
        if approx_bytes > self.tx_sets_max_bytes {
            tracing::warn!(
                %id,
                approx_bytes,
                max_bytes = self.tx_sets_max_bytes,
                "skipping tx_sets_cache insert for TxSet exceeding total cache byte budget"
            );
            return;
        }
        self.tx_set_node_cache.index_map(tx_set.shamap());
        let mut remaining_scans = self.tx_sets_order.len();
        while (self.tx_sets_cache.len() >= MAX_TX_SET_CACHE
            || self.tx_sets_bytes.saturating_add(approx_bytes) > self.tx_sets_max_bytes)
            && remaining_scans > 0
        {
            remaining_scans -= 1;
            let Some((evict_key, evict_bytes)) = self.tx_sets_order.pop_front() else {
                break;
            };
            if self.pinned_tx_sets.contains(&evict_key) {
                self.tx_sets_order.push_back((evict_key, evict_bytes));
                continue;
            }
            if self.tx_sets_cache.remove(&evict_key).is_some() {
                self.tx_sets_bytes = self.tx_sets_bytes.saturating_sub(evict_bytes);
            }
        }
        self.tx_sets_cache.insert(id, tx_set);
        self.tx_sets_order.push_back((id, approx_bytes));
        self.tx_sets_bytes = self.tx_sets_bytes.saturating_add(approx_bytes);
    }

    /// Looks up a cached candidate `TxSet`.
    #[must_use]
    pub fn get_tx_set_cached(&self, hash: &Hash256) -> Option<TxSet> {
        self.tx_sets_cache.get(hash).cloned()
    }

    /// Resizes (replaces) `tx_set_node_cache` with a new node capacity (e.g. expanded in
    /// sub-second high-TPS mode while keeping Mainnet's 8,192 default unchanged).
    pub fn set_tx_set_node_cache_cap(&mut self, cap: usize) {
        self.tx_set_node_cache = SHAMapNodeCache::new(SHAMapKind::TransactionNoMeta, cap);
    }

    /// Indexes a single locally admitted transaction leaf into `tx_set_node_cache` so
    /// `graft_tx_set` can satisfy candidate `TxSet` leaves locally without extra WAN RTTs.
    pub fn cache_tx_leaf(&mut self, tx_id: Hash256, raw_tx: &[u8]) {
        let _ = self.tx_set_node_cache.insert_leaf(tx_id.0, raw_tx.to_vec());
    }

    /// Grafts any matching cached `TxSet` subtrees or leaves into `target`.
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

    fn record_validated(&mut self, seq: u32, hash: Hash256) {
        self.seq_to_hash.insert(seq, hash);
        if self.validated_seqs.insert(seq) {
            insert_validated_range(&mut self.validated_ranges, seq);
        }
        self.validated_hashes.insert(hash);
    }

    fn prune_retired_tx_store_seqs(&mut self) {
        let Some(tx_store) = self.tx_store.as_ref().map(Arc::clone) else {
            return;
        };
        let mut retired = std::mem::take(&mut self.deferred_retired_seqs);
        retired.extend(tx_store.drain_retired_seqs());
        if retired.is_empty() {
            return;
        }
        let mut pruned_seqs = HashSet::new();
        let mut pruned_hashes = HashSet::new();
        for seq in retired {
            if seq == self.validated_seq || seq == self.lcl_seq {
                if !self.deferred_retired_seqs.contains(&seq) {
                    self.deferred_retired_seqs.push(seq);
                }
                continue;
            }
            let current_hash = self.seq_to_hash.get(&seq).copied();
            let by_seq_live = match tx_store.fetch_ledger_hash_by_seq(seq) {
                Ok(opt) => opt.is_some(),
                Err(_) => {
                    if !self.deferred_retired_seqs.contains(&seq) {
                        self.deferred_retired_seqs.push(seq);
                    }
                    continue;
                }
            };
            let by_hash_live = match current_hash {
                Some(h) => {
                    if self.pending_persist.contains_key(&h)
                        || self.pending_flat_persist.contains(&h)
                    {
                        true
                    } else {
                        match tx_store.contains(&h.0) {
                            Ok(present) => present,
                            Err(_) => {
                                if !self.deferred_retired_seqs.contains(&seq) {
                                    self.deferred_retired_seqs.push(seq);
                                }
                                continue;
                            }
                        }
                    }
                }
                None => false,
            };
            if by_seq_live || by_hash_live {
                continue;
            }
            pruned_seqs.insert(seq);
            if self.validated_seqs.remove(&seq) {
                remove_validated_range(&mut self.validated_ranges, seq);
            }
            if let Some(hash) = self.seq_to_hash.remove(&seq) {
                self.validated_hashes.remove(&hash);
                pruned_hashes.insert(hash);
            }
        }
        if !pruned_seqs.is_empty() {
            self.flat_tx_cache.retain(|h, (hdr, _)| {
                let drop = pruned_hashes.contains(h)
                    || (pruned_seqs.contains(&hdr.ledger_seq)
                        && !tx_store.contains(&h.0).unwrap_or(false)
                        && !self.pending_persist.contains_key(h)
                        && !self.pending_flat_persist.contains(h));
                !drop
            });
            self.flat_tx_order
                .retain(|h| self.flat_tx_cache.contains_key(h));
            self.snapshots_by_hash.retain(|h, snap| {
                let drop = pruned_hashes.contains(h)
                    || (pruned_seqs.contains(&snap.header.ledger_seq)
                        && !tx_store.contains(&h.0).unwrap_or(false)
                        && !self.pending_persist.contains_key(h)
                        && !self.pending_flat_persist.contains(h));
                !drop
            });
            self.snapshot_order
                .retain(|h| self.snapshots_by_hash.contains_key(h));
        }
    }

    /// Formats `complete_ledgers` in `rippled` range notation (`"1"`, `"1-7"`, `"1-3,5-7"`).
    #[must_use]
    pub fn complete_ledgers(&self) -> String {
        if self.validated_ranges.is_empty() {
            return "empty".to_owned();
        }
        self.validated_ranges
            .iter()
            .map(|&(start, end)| format_seq_range(start, end))
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Returns the number of disjoint gaps in `complete_ledgers` (`0` when contiguous or empty).
    #[must_use]
    pub fn complete_ledgers_gaps(&self) -> usize {
        self.validated_ranges.len().saturating_sub(1)
    }

    #[cfg(test)]
    pub(crate) fn clear_validated_for_test(&mut self) {
        self.validated_seqs.clear();
        self.validated_ranges.clear();
        self.validated_hashes.clear();
        self.validated_seq = 0;
        self.validated_tip_seq.store(0, Ordering::Release);
        self.validated_hash = Hash256::ZERO;
        if let Some(flat_lock) = &self.flat {
            if let Ok(_flat) = flat_lock.lock() {
                self.store_metrics
                    .bonneville_validated_seq
                    .store(0, Ordering::Release);
            }
        } else {
            self.store_metrics
                .bonneville_validated_seq
                .store(0, Ordering::Release);
        }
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

    /// Returns the lock-free Bonneville live state leaf count cached in `StorageMetrics`
    /// (`0` if unavailable). Never acquires `Mutex<FlatState>`, preventing telemetry ticks
    /// from stalling behind background Bonneville compaction or off-loop disk commits.
    #[must_use]
    pub fn flat_live_leaf_count(&self) -> usize {
        self.store_metrics
            .bonneville_live_leaf_count
            .load(Ordering::Relaxed)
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
        if self.flat.is_some()
            && !self
                .get_header(&self.validated_hash)
                .is_some_and(|hdr| self.flat_retains_header(&hdr))
        {
            return Ok(());
        }
        if let Some(path) = &self.validated_meta_path {
            write_validated_tip(path, self.validated_seq, self.validated_hash)?;
        }
        Ok(())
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

fn build_validated_ranges(seqs: &BTreeSet<u32>) -> Vec<(u32, u32)> {
    let mut ranges = Vec::new();
    for &seq in seqs {
        insert_validated_range(&mut ranges, seq);
    }
    ranges
}

fn insert_validated_range(ranges: &mut Vec<(u32, u32)>, seq: u32) {
    if let Some(last) = ranges.last_mut() {
        if seq == last.1.saturating_add(1) && seq > last.1 {
            last.1 = seq;
            return;
        }
        if seq > last.1 {
            ranges.push((seq, seq));
            return;
        }
    }
    let idx = ranges.partition_point(|&(_, end)| end < seq);
    if idx < ranges.len() && ranges[idx].0 <= seq {
        return;
    }
    let merge_prev = idx > 0 && ranges[idx - 1].1.checked_add(1) == Some(seq);
    let merge_next = idx < ranges.len() && seq.checked_add(1) == Some(ranges[idx].0);
    match (merge_prev, merge_next) {
        (true, true) => {
            ranges[idx - 1].1 = ranges[idx].1;
            ranges.remove(idx);
        }
        (true, false) => ranges[idx - 1].1 = seq,
        (false, true) => ranges[idx].0 = seq,
        (false, false) => ranges.insert(idx, (seq, seq)),
    }
}

fn remove_validated_range(ranges: &mut Vec<(u32, u32)>, seq: u32) {
    let idx = ranges.partition_point(|&(_, end)| end < seq);
    if idx >= ranges.len() || seq < ranges[idx].0 {
        return;
    }
    let (start, end) = ranges[idx];
    if start == end {
        ranges.remove(idx);
    } else if seq == start {
        ranges[idx].0 = start + 1;
    } else if seq == end {
        ranges[idx].1 = end - 1;
    } else {
        ranges[idx].1 = seq - 1;
        ranges.insert(idx + 1, (seq + 1, end));
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod h8_tests {
    use super::*;
    use xrpl_shamap::SHAMapNodeID;

    #[test]
    fn commit_flat_locked_handles_pruned_state_without_panicking() {
        let dir = std::env::temp_dir().join(format!(
            "xrpl-validator-h8-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let mut cfg = FlatStateConfig::new(&dir);
        cfg.sync = xrpl_bonneville::SyncMode::Never;
        let mut flat = FlatState::create(cfg).unwrap();

        let k1 = [0x10u8; 32];
        let k2 = [0x20u8; 32];
        let v1 = vec![0xAAu8; 32];
        let v2 = vec![0xBBu8; 32];
        let v1_next = vec![0xCCu8; 32];

        let mut parent = SHAMap::new(SHAMapKind::State);
        parent.insert(k1, v1.clone()).unwrap();
        parent.insert(k2, v2.clone()).unwrap();
        let mut child_full = parent.clone();
        parent.set_immutable();

        let mut h1 = LedgerHeader {
            ledger_seq: 1,
            account_hash: parent.root_hash(),
            ..LedgerHeader::default()
        };
        h1.update_hash();
        flat.apply_ledger(1, &h1.encode_raw(false), &[(k1, Some(v1)), (k2, Some(v2))])
            .unwrap();

        child_full.update(k1, v1_next.clone()).unwrap();
        child_full.set_immutable();

        // Build a pruned-base parent SHAMap (only root installed, branches Unloaded),
        // matching `flat.root_hash()`. `try_diff` returns Err where `diff()` panicked,
        // and `commit_flat_locked` falls back to `flat.diff_to_shamap(&child_full)`.
        let mut parent_pruned = SHAMap::new_syncing(SHAMapKind::State, parent.root_hash());
        let p_nodes = parent
            .get_node_fat(&SHAMapNodeID::root(), 64, true)
            .unwrap();
        for (id, bytes) in &p_nodes {
            if id.is_root() {
                parent_pruned.add_root_node_wire(bytes).unwrap();
            }
        }
        assert!(!parent_pruned.is_complete());
        assert!(parent_pruned.try_diff(&child_full).is_err());

        let mut h2 = LedgerHeader {
            ledger_seq: 2,
            parent_hash: h1.hash,
            account_hash: child_full.root_hash(),
            ..LedgerHeader::default()
        };
        h2.update_hash();

        let flat_lock = Mutex::new(flat);
        let metrics = StorageMetrics::default();
        assert!(
            commit_flat_locked(
                &flat_lock,
                &h2,
                Some(&parent_pruned),
                &child_full,
                &metrics,
                false,
                0,
            )
            .unwrap()
            .0
        );
        let guard = flat_lock.lock().unwrap();
        assert_eq!(guard.latest_seq(), 2);
        assert_eq!(guard.root_hash(), child_full.root_hash());
        assert_eq!(guard.get(&k1).unwrap().as_deref(), Some(v1_next.as_slice()));

        // Mismatched unloaded subtree on `state` returns a recoverable Err instead of panicking.
        let mut bad_pruned = SHAMap::new_syncing(SHAMapKind::State, parent.root_hash());
        for (id, bytes) in &p_nodes {
            if id.is_root() {
                bad_pruned.add_root_node_wire(bytes).unwrap();
            }
        }
        let mut h3 = LedgerHeader {
            ledger_seq: 3,
            parent_hash: h2.hash,
            account_hash: parent.root_hash(),
            ..LedgerHeader::default()
        };
        h3.update_hash();
        drop(guard);
        assert!(commit_flat_locked(
            &flat_lock,
            &h3,
            Some(&child_full),
            &bad_pruned,
            &metrics,
            false,
            0,
        )
        .is_err());

        drop(flat_lock);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validated_hashes_range_and_o1_lookup_are_bounded_and_exact() {
        let mut mgr =
            LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).unwrap();

        // Seed 5,000 synthetic validated ledgers in the in-memory index.
        let mut expected = Vec::new();
        for seq in 2u32..=5_001 {
            let mut h_bytes = [0u8; 32];
            h_bytes[..4].copy_from_slice(&seq.to_be_bytes());
            let hash = Hash256(h_bytes);
            mgr.record_validated(seq, hash);
            if (1_500..=1_510).contains(&seq) {
                expected.push((seq, hash));
            }
        }

        // O(log N + range) query returns ONLY the requested sub-range in ascending order.
        let slice = mgr.validated_hashes_in_range(1_500, 1_510);
        assert_eq!(slice, expected);
        assert!(mgr.validated_hashes_in_range(2_000, 1_999).is_empty());

        // O(1) validated hash index contains every validated hash and rejects unknown ones.
        assert!(mgr.is_known_validated_hash(&mgr.validated().1));
        assert!(mgr.is_known_validated_hash(&expected[0].1));
        assert!(mgr.is_known_validated_hash(&expected[10].1));
        assert!(!mgr.is_known_validated_hash(&Hash256([0xEE; 32])));
    }

    #[test]
    fn online_delete_prunes_validated_indexes_and_updates_complete_ledgers() {
        let dir = std::env::temp_dir().join(format!(
            "challenger_online_delete_prune_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        cfg.node_db.online_delete = Some(4);

        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        let mut hashes_by_seq = HashMap::new();
        hashes_by_seq.insert(1u32, mgr.lcl().1);

        let mut parent_header = mgr.get_header(&mgr.lcl().1).unwrap();
        for seq in 2u32..=12 {
            let req = CloseLedgerRequest {
                parent_header: parent_header.clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 100 + seq * 10,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            let hdr = mgr.close_ledger(&req).unwrap();
            let hash = hdr.hash256();
            mgr.mark_validated(hash, seq).unwrap();
            hashes_by_seq.insert(seq, hash);
            parent_header = hdr;
        }

        // With online_delete=4 and 12 ledgers (1..=12), segments 1 (1..=4) and 2 (5..=8)
        // have rotated out and only ledgers 9..=12 remain retained.
        assert_eq!(mgr.validated_seq_bounds(), (9, 12));
        assert_eq!(mgr.complete_ledgers(), "9-12");
        assert_eq!(mgr.complete_ledgers_gaps(), 0);
        assert_eq!(mgr.validated_seqs.len(), 4);
        assert_eq!(mgr.seq_to_hash.len(), 4);
        assert_eq!(mgr.validated_hashes.len(), 4);

        for pruned_seq in 1u32..=8 {
            let hash = hashes_by_seq[&pruned_seq];
            assert!(!mgr.validated_seqs.contains(&pruned_seq));
            assert!(!mgr.seq_to_hash.contains_key(&pruned_seq));
            assert!(!mgr.validated_hashes.contains(&hash));
        }
        for retained_seq in 9u32..=12 {
            let hash = hashes_by_seq[&retained_seq];
            assert!(mgr.validated_seqs.contains(&retained_seq));
            assert_eq!(mgr.seq_to_hash.get(&retained_seq), Some(&hash));
            assert!(mgr.validated_hashes.contains(&hash));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_protects_live_ledgers_evicts_caches_and_prevents_ancestor_resurrection() {
        let dir = std::env::temp_dir().join(format!(
            "challenger_prune_resurrection_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        cfg.node_db.online_delete = Some(4);

        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        let mut headers_by_seq = HashMap::new();
        headers_by_seq.insert(1u32, mgr.get_header(&mgr.lcl().1).unwrap());

        let mut parent_header = headers_by_seq[&1].clone();
        for seq in 2u32..=12 {
            let req = CloseLedgerRequest {
                parent_header: parent_header.clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 100 + seq * 10,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            let hdr = mgr.close_ledger(&req).unwrap();
            let hash = hdr.hash256();
            mgr.mark_validated(hash, seq).unwrap();
            headers_by_seq.insert(seq, hdr.clone());
            parent_header = hdr;
        }

        // 1. Pruned ledgers (1..=8) must be evicted from both in-memory caches and order deques.
        for pruned_seq in 1u32..=8 {
            let hash = headers_by_seq[&pruned_seq].hash256();
            assert!(!mgr.flat_tx_cache.contains_key(&hash));
            assert!(!mgr.flat_tx_order.contains(&hash));
            assert!(!mgr.snapshots_by_hash.contains_key(&hash));
            assert!(!mgr.snapshot_order.contains(&hash));
        }

        // 2. Live-ledger protection: a seq still in tx_store (seq 9) or pending_flat_persist
        //    must not be pruned even if listed in deferred_retired_seqs.
        let h9 = headers_by_seq[&9].hash256();
        let pending_hash = Hash256([0xAB; 32]);
        mgr.record_validated(77, pending_hash);
        mgr.pending_flat_persist.insert(pending_hash);
        mgr.deferred_retired_seqs.extend([9u32, 77u32]);
        mgr.prune_retired_tx_store_seqs();
        assert!(mgr.validated_seqs.contains(&9));
        assert_eq!(mgr.seq_to_hash.get(&9), Some(&h9));
        assert!(mgr.validated_seqs.contains(&77));
        assert_eq!(mgr.seq_to_hash.get(&77), Some(&pending_hash));
        mgr.pending_flat_persist.remove(&pending_hash);

        // 3. Ancestor walk in mark_validated_inner must NOT resurrect pruned seq 8 from cache.
        let hdr8 = headers_by_seq[&8].clone();
        let h8 = hdr8.hash256();
        let mut empty_tx = SHAMap::new(SHAMapKind::TransactionWithMeta);
        empty_tx.set_immutable();
        mgr.cache_flat_tx(h8, hdr8, empty_tx);
        mgr.validated_seqs.remove(&9);
        remove_validated_range(&mut mgr.validated_ranges, 9);
        mgr.mark_validated(h9, 9).unwrap();
        assert!(mgr.validated_seqs.contains(&9));
        assert!(
            !mgr.validated_seqs.contains(&8),
            "pruned ancestor 8 must not be resurrected from flat_tx_cache"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn acquired_fork_below_flat_tip_stages_rollback_and_switch_lcl_reports_validated_conflict() {
        let dir = std::env::temp_dir().join(format!(
            "challenger_fork_rollback_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;

        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        let hdr1 = mgr.get_header(&mgr.lcl().1).unwrap();
        let state1 = mgr.lcl_snapshot().unwrap().state_map;

        // Close unvalidated ledgers 2 and 3 so Bonneville tip is at seq 3 while seq 2 is retained.
        let hdr2 = mgr
            .close_ledger(&CloseLedgerRequest {
                parent_header: hdr1.clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 120,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .unwrap();
        let hdr3 = mgr
            .close_ledger(&CloseLedgerRequest {
                parent_header: hdr2.clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 130,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .unwrap();
        assert_eq!(mgr.flat_state().unwrap().lock().unwrap().latest_seq(), 3);

        // Construct an alternate fork ledger at seq 2 (< flat.latest_seq() == 3).
        let extra_key = [0x42u8; 32];
        let extra_val = vec![0x99u8; 32];
        let mut fork2_state = state1.snapshot();
        fork2_state.insert(extra_key, extra_val.clone()).unwrap();
        fork2_state.set_immutable();
        let mut fork2_tx = SHAMap::new(SHAMapKind::TransactionWithMeta);
        fork2_tx.set_immutable();
        let mut fork2_hdr = LedgerHeader {
            ledger_seq: 2,
            parent_hash: hdr1.hash,
            account_hash: fork2_state.root_hash(),
            tx_hash: fork2_tx.root_hash(),
            close_time: 125,
            close_time_resolution: 10,
            ..LedgerHeader::default()
        };
        fork2_hdr.update_hash();
        let fork2_hash = fork2_hdr.hash256();
        assert_ne!(fork2_hash, hdr2.hash256());

        // Acquiring fork2 must stage a rollback PendingFlatFork without evicting seq 3 yet.
        mgr.store_acquired_ledger(fork2_hdr.clone(), fork2_state, fork2_tx)
            .unwrap();
        {
            let flat = mgr.flat_state().unwrap();
            let guard = flat.lock().unwrap();
            assert_eq!(guard.latest_seq(), 3);
            assert_eq!(guard.root_hash(), hdr3.account_hash);
        }
        assert_eq!(
            mgr.staged_flat_forks
                .get(&fork2_hash)
                .and_then(|f| f.rollback_to_seq),
            Some(2)
        );
        assert!(mgr.has_executable_ledger(&fork2_hash));

        // switch_lcl rolls Bonneville back to seq 2 and installs fork2 cleanly.
        assert_eq!(mgr.switch_lcl(fork2_hash, 2), SwitchLclResult::Switched);
        assert_eq!(mgr.lcl(), (2, fork2_hash));
        {
            let flat = mgr.flat_state().unwrap();
            let guard = flat.lock().unwrap();
            assert_eq!(guard.latest_seq(), 2);
            assert_eq!(guard.root_hash(), fork2_hdr.account_hash);
            assert_eq!(
                guard.get(&extra_key).unwrap().as_deref(),
                Some(extra_val.as_slice())
            );
        }
        assert_eq!(
            mgr.switch_lcl(fork2_hash, 2),
            SwitchLclResult::AlreadyCurrent
        );

        // Validating fork2 makes switching to the conflicting seq-2 hash report ConflictsWithValidated.
        mgr.mark_validated(fork2_hash, 2).unwrap();
        assert_eq!(
            mgr.switch_lcl(hdr2.hash256(), 2),
            SwitchLclResult::ConflictsWithValidated
        );
        assert_eq!(
            mgr.switch_lcl(Hash256([0xEE; 32]), 99),
            SwitchLclResult::MissingState
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mark_validated_with_missing_flat_state_preserves_lcl_and_flushes_on_install() {
        let dir = std::env::temp_dir().join(format!(
            "challenger_missing_flat_val_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;

        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        let (gen_seq, gen_hash) = mgr.lcl();
        assert_eq!(gen_seq, 1);
        let hdr1 = mgr.get_header(&gen_hash).unwrap();
        let state1 = mgr.lcl_snapshot().unwrap().state_map;

        // Build ledger 2 and persist ONLY its header + tx_map (leaving Bonneville without seq 2).
        let extra_key = [0x77u8; 32];
        let extra_val = vec![0x55u8; 32];
        let mut state2 = state1.snapshot();
        state2.insert(extra_key, extra_val).unwrap();
        state2.set_immutable();
        let mut tx2 = SHAMap::new(SHAMapKind::TransactionWithMeta);
        tx2.set_immutable();
        let mut hdr2 = LedgerHeader {
            ledger_seq: 2,
            parent_hash: hdr1.hash,
            account_hash: state2.root_hash(),
            tx_hash: tx2.root_hash(),
            close_time: 140,
            close_time_resolution: 10,
            ..LedgerHeader::default()
        };
        hdr2.update_hash();
        let hash2 = hdr2.hash256();
        save_ledger_header_and_tx_map(mgr.store.as_ref(), &hdr2, &tx2).unwrap();
        assert!(!mgr.flat_retains_header(&hdr2));

        // mark_validated_inner with missing_flat_state must NOT return MissingNode or advance LCL.
        let pending = mgr.mark_validated_deferred_io(hash2, 2).unwrap();
        assert!(pending.is_none());
        assert_eq!(mgr.lcl(), (1, gen_hash));
        assert_eq!(mgr.deferred_validated_tip, Some((2, hash2)));
        let validated_path = dir.join(VALIDATED_TIP_FILENAME);
        assert_eq!(
            read_validated_tip(&validated_path).unwrap(),
            Some((1, gen_hash))
        );

        // Installing executable state via store_acquired_ledger flushes deferred_validated_tip.
        mgr.store_acquired_ledger(hdr2, state2, tx2).unwrap();
        assert_eq!(mgr.deferred_validated_tip, None);
        assert_eq!(mgr.durable_validated(), (2, hash2));
        assert_eq!(
            read_validated_tip(&validated_path).unwrap(),
            Some((2, hash2))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_close_job_refuses_to_rollback_validated_bonneville_state() {
        let dir = std::env::temp_dir().join(format!(
            "stale-close-validated-guard-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        let hdr1 = mgr.lcl_snapshot().unwrap().header;

        // Close seq 2 cleanly (parent of the racing close).
        let hdr2 = mgr
            .close_ledger(&CloseLedgerRequest {
                parent_header: hdr1,
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 120,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .unwrap();
        assert_eq!(hdr2.ledger_seq, 2);
        mgr.mark_validated(hdr2.hash256(), 2).unwrap();

        // Prepare an off-loop close job for seq 3 on parent seq 2 (not yet executed).
        let stale_job = mgr
            .prepare_close_ledger(CloseLedgerRequest {
                parent_header: hdr2.clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 130,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .unwrap();

        // While `stale_job` is in flight, acquire and validate a DIFFERENT seq 3 ledger
        // (with a distinct account_hash) into Bonneville.
        let state2 = mgr
            .get_snapshot(&hdr2.hash256())
            .unwrap()
            .unwrap()
            .state_map;
        let mut val_state3 = state2.snapshot();
        val_state3.insert([0x42u8; 32], vec![0x99u8; 32]).unwrap();
        val_state3.set_immutable();
        let mut val_tx3 = SHAMap::new(SHAMapKind::TransactionWithMeta);
        val_tx3.set_immutable();
        let mut val_hdr3 = LedgerHeader {
            ledger_seq: 3,
            parent_hash: hdr2.hash,
            account_hash: val_state3.root_hash(),
            tx_hash: val_tx3.root_hash(),
            close_time: 130,
            close_time_resolution: 10,
            ..LedgerHeader::default()
        };
        val_hdr3.update_hash();
        let val_hash3 = val_hdr3.hash256();
        mgr.store_acquired_ledger(val_hdr3.clone(), val_state3, val_tx3)
            .unwrap();
        mgr.mark_validated(val_hash3, 3).unwrap();

        // Execute the stale close job: it must refuse to roll back validated seq 3.
        let (_req, res) = stale_job.execute();
        assert!(
            res.is_err(),
            "stale close job must refuse to roll back Bonneville past validated seq 3"
        );

        // Verify Bonneville still holds validated seq 3 intact.
        let flat = mgr.flat_state().unwrap();
        let g = flat.lock().unwrap();
        assert_eq!(g.latest_seq(), 3);
        assert_eq!(g.root_at(3), Some(val_hdr3.account_hash));
        drop(g);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mark_validated_installs_staged_fork_and_updates_watermark_atomically() {
        let dir = std::env::temp_dir().join(format!(
            "xrpl_mark_validated_atomic_watermark_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        let hdr1 = mgr.lcl_snapshot().unwrap().header;

        // Close & validate seq 2.
        let hdr2 = mgr
            .close_ledger(&CloseLedgerRequest {
                parent_header: hdr1,
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 120,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .unwrap();
        mgr.mark_validated(hdr2.hash256(), 2).unwrap();

        // Close an unvalidated seq 3 on Bonneville.
        let _unval_hdr3 = mgr
            .close_ledger(&CloseLedgerRequest {
                parent_header: hdr2.clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 130,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .unwrap();

        // Stage a competing same-seq fork at seq 3 (different account_hash).
        let state2 = mgr
            .get_snapshot(&hdr2.hash256())
            .unwrap()
            .unwrap()
            .state_map;
        let mut fork_state3 = state2.snapshot();
        fork_state3.insert([0x77u8; 32], vec![0x55u8; 32]).unwrap();
        fork_state3.set_immutable();
        let mut fork_tx3 = SHAMap::new(SHAMapKind::TransactionWithMeta);
        fork_tx3.set_immutable();
        let mut fork_hdr3 = LedgerHeader {
            ledger_seq: 3,
            parent_hash: hdr2.hash,
            account_hash: fork_state3.root_hash(),
            tx_hash: fork_tx3.root_hash(),
            close_time: 130,
            close_time_resolution: 10,
            ..LedgerHeader::default()
        };
        fork_hdr3.update_hash();
        let fork_hash3 = fork_hdr3.hash256();
        let fork_root3 = fork_hdr3.account_hash;
        mgr.store_acquired_ledger(fork_hdr3.clone(), fork_state3, fork_tx3)
            .unwrap();
        assert!(
            mgr.staged_flat_forks.contains_key(&fork_hash3),
            "competing same-seq acquired ledger must be staged in staged_flat_forks"
        );

        // Spawn a tight observer thread that repeatedly acquires `flat.lock()` and checks
        // that whenever Bonneville reflects `fork_root3` at seq 3, `bonneville_validated_seq`
        // is ALREADY >= 3 (zero lock gap between fork installation and watermark update).
        let flat = mgr.flat_state().unwrap();
        let metrics = Arc::clone(&mgr.store_metrics);
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let gap_observed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_c = Arc::clone(&done);
        let gap_c = Arc::clone(&gap_observed);
        let flat_c = Arc::clone(&flat);
        let observer = std::thread::spawn(move || {
            while !done_c.load(Ordering::Acquire) {
                let g = flat_c.lock().unwrap();
                if g.root_at(3) == Some(fork_root3)
                    && metrics.bonneville_validated_seq.load(Ordering::Acquire) < 3
                {
                    gap_c.store(true, Ordering::Release);
                }
                drop(g);
                std::thread::yield_now();
            }
        });

        mgr.mark_validated(fork_hash3, 3).unwrap();
        done.store(true, Ordering::Release);
        observer.join().unwrap();

        assert!(
            !gap_observed.load(Ordering::Acquire),
            "observer must never see installed validated fork with stale bonneville_validated_seq"
        );
        assert_eq!(
            mgr.store_metrics
                .bonneville_validated_seq
                .load(Ordering::Acquire),
            3
        );
        assert_eq!(flat.lock().unwrap().root_at(3), Some(fork_root3));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tx_sets_cache_enforces_total_byte_budget_and_fifo_eviction() {
        let dir = std::env::temp_dir().join(format!(
            "xrpl-rs-txset-budget-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();

        // Build three ~1 KiB TxSets (1 tx of 1000 bytes + 64-byte leaf overhead = 1064 bytes each).
        let make_set = |tag: u8, payload_len: usize| {
            let mut set = TxSet::new();
            let key = Hash256(xrpl_crypto::sha512_half(&[tag]));
            set.insert(key, vec![tag; payload_len]).unwrap();
            set
        };
        let s1 = make_set(1, 1000);
        let s2 = make_set(2, 1000);
        let s3 = make_set(3, 1000);
        let s_huge = make_set(4, 3000);

        let entry_bytes = tx_set_approx_bytes(&s1);
        assert_eq!(entry_bytes, 1064);
        // Budget fits exactly 2 entries (2128 bytes), well below MAX_TX_SET_CACHE (128).
        mgr.tx_sets_max_bytes = entry_bytes * 2;

        mgr.insert_tx_set(s1.clone());
        mgr.insert_tx_set(s2.clone());
        assert_eq!(mgr.tx_sets_cache.len(), 2);
        assert_eq!(mgr.tx_sets_bytes, entry_bytes * 2);
        assert!(mgr.get_tx_set_cached(&s1.id()).is_some());
        assert!(mgr.get_tx_set_cached(&s2.id()).is_some());

        // Inserting s3 must FIFO-evict s1 so total bytes stay within budget.
        mgr.insert_tx_set(s3.clone());
        assert_eq!(mgr.tx_sets_cache.len(), 2);
        assert_eq!(mgr.tx_sets_bytes, entry_bytes * 2);
        assert!(
            mgr.get_tx_set_cached(&s1.id()).is_none(),
            "oldest TxSet s1 must be FIFO-evicted when byte budget is exceeded"
        );
        assert!(mgr.get_tx_set_cached(&s2.id()).is_some());
        assert!(mgr.get_tx_set_cached(&s3.id()).is_some());

        // A single TxSet exceeding the entire byte budget must be skipped without evicting s2/s3.
        mgr.insert_tx_set(s_huge.clone());
        assert!(mgr.get_tx_set_cached(&s_huge.id()).is_none());
        assert_eq!(mgr.tx_sets_cache.len(), 2);
        assert!(mgr.get_tx_set_cached(&s2.id()).is_some());
        assert!(mgr.get_tx_set_cached(&s3.id()).is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pinned_tx_set_survives_fifo_eviction_and_all_pinned_terminates() {
        let dir = std::env::temp_dir().join(format!(
            "xrpl-rs-txset-pin-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();

        let make_set = |tag: u8, payload_len: usize| {
            let mut set = TxSet::new();
            let key = Hash256(xrpl_crypto::sha512_half(&[tag]));
            set.insert(key, vec![tag; payload_len]).unwrap();
            set
        };
        let s1 = make_set(10, 1000);
        let s2 = make_set(11, 1000);
        let s3 = make_set(12, 1000);
        let s4 = make_set(13, 1000);

        let entry_bytes = tx_set_approx_bytes(&s1);
        // Budget fits 2 entries.
        mgr.tx_sets_max_bytes = entry_bytes * 2;

        // Insert s1 (oldest) and s2, and pin s1.
        mgr.insert_tx_set(s1.clone());
        mgr.insert_tx_set(s2.clone());
        mgr.pin_tx_set(s1.id());

        // Inserting s3 must skip pinned s1 and evict unpinned s2 instead.
        mgr.insert_tx_set(s3.clone());
        assert!(
            mgr.get_tx_set_cached(&s1.id()).is_some(),
            "pinned TxSet s1 must survive FIFO eviction"
        );
        assert!(
            mgr.get_tx_set_cached(&s2.id()).is_none(),
            "unpinned TxSet s2 must be evicted instead of pinned s1"
        );
        assert!(mgr.get_tx_set_cached(&s3.id()).is_some());

        // Pin both remaining entries (s1 and s3) via set_pinned_tx_sets, then insert s4:
        // eviction loop must terminate cleanly without evicting either pinned set.
        mgr.set_pinned_tx_sets([s1.id(), s3.id()]);
        mgr.insert_tx_set(s4.clone());
        assert!(mgr.get_tx_set_cached(&s1.id()).is_some());
        assert!(mgr.get_tx_set_cached(&s3.id()).is_some());
        assert!(mgr.get_tx_set_cached(&s4.id()).is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn flat_live_leaf_count_and_try_snapshots_never_block_under_flat_lock_contention() {
        let dir = std::env::temp_dir().join(format!(
            "xrpl-rs-flat-lock-nonblocking-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        let mgr = LedgerManager::open_or_init(&cfg).unwrap();
        let (lcl_seq, lcl_hash) = mgr.lcl();
        let expected_leaves = mgr.flat_live_leaf_count();
        assert!(
            expected_leaves > 0,
            "genesis flat state should have live leaves"
        );

        let flat_lock = mgr.flat_state().expect("bonneville flat state present");
        let (locked_tx, locked_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let holder = std::thread::spawn(move || {
            let _held = flat_lock.lock().unwrap();
            let _ = locked_tx.send(());
            let _ = release_rx.recv_timeout(std::time::Duration::from_secs(5));
        });
        locked_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("holder thread should acquire flat_lock");

        let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<(usize, bool)>(1);
        std::thread::scope(|s| {
            s.spawn(|| {
                let leaves = mgr.flat_live_leaf_count();
                let contended = mgr
                    .state_snapshots_for_entries_try(&[(lcl_seq, lcl_hash)])
                    .is_none();
                let _ = done_tx.send((leaves, contended));
            });
            let (leaves, contended) = done_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("event-loop helpers must not block while flat_lock is held");
            assert_eq!(leaves, expected_leaves);
            assert!(
                contended,
                "try_lock snapshot capture must report contention (None) while flat_lock is held"
            );
            let _ = release_tx.send(());
        });
        holder.join().unwrap();

        let snaps_after = mgr
            .state_snapshots_for_entries_try(&[(lcl_seq, lcl_hash)])
            .expect("try_lock snapshot capture must succeed once flat_lock is released");
        assert_eq!(snaps_after.len(), 1);
        assert!(
            snaps_after[0].is_some(),
            "snapshot must be present once flat_lock is released"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
