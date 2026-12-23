//! Stateful property-based tests for `xrpl-bonneville` (`FlatState`) storage,
//! same-sequence ledger replacement, compaction atomicity, unclosed-drop journal
//! replay, and `SyncMode::PerLedger` durability.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use proptest::prelude::*;
use xrpl_bonneville::{
    CompactOptions, FlatState, FlatStateConfig, Hash, HashIndexMode, Key, SyncMode,
};
use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory removed automatically on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("xrpl_bonneville_pbt_{tag}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Deterministic 24-key universe with deliberate shared nibble prefixes to force
/// SHAMap inner-node splits, collapses, updates, and deletions.
const KEY_UNIVERSE_SIZE: usize = 24;

fn key_for_slot(slot: u8) -> Key {
    let idx = (slot as usize) % KEY_UNIVERSE_SIZE;
    let mut k = [0u8; 32];
    match idx {
        // Group A: share first 2 bytes [0x00, 0x00, ...]
        0..=5 => {
            k[2] = idx as u8;
            k[31] = (idx as u8).wrapping_mul(17).wrapping_add(1);
        }
        // Group B: share first byte [0x00, 0x10..0x15, ...]
        6..=11 => {
            k[1] = 0x10 + (idx - 6) as u8;
            k[31] = idx as u8;
        }
        // Group C: share nibble 0xA_ across multiple depths
        12..=17 => {
            k[0] = 0xA0 | ((idx - 12) as u8 % 3);
            k[1] = ((idx - 12) as u8) << 4;
            k[31] = 0xEE;
        }
        // Group D: high keys including near-max
        _ => {
            k[0] = 0xF0 + (idx - 18) as u8;
            k[31] = 0xFF - (idx - 18) as u8;
        }
    }
    k
}

fn all_universe_keys() -> Vec<Key> {
    let mut keys: Vec<Key> = (0..KEY_UNIVERSE_SIZE as u8).map(key_for_slot).collect();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), KEY_UNIVERSE_SIZE);
    keys
}

/// Pure-Rust reference SHAMap root hash for a state map.
fn reference_root_hash(state: &BTreeMap<Key, Vec<u8>>) -> Hash {
    if state.is_empty() {
        return [0u8; 32];
    }
    let mut map = SHAMap::new(SHAMapKind::State);
    for (k, v) in state {
        map.put(*k, v.clone()).expect("reference SHAMap put");
    }
    map.root_hash()
}

/// Builds a canonical 118-byte `LedgerHeader` with explicit metadata fields.
fn encode_ledger_header(
    seq: u32,
    account_hash: Hash,
    drops: u64,
    close_time: u32,
    tx_seed: u8,
    close_flags: u8,
) -> Vec<u8> {
    let mut tx_hash = [0u8; 32];
    tx_hash[0] = tx_seed;
    tx_hash[31] = tx_seed.wrapping_mul(31);
    let mut parent_hash = [0u8; 32];
    parent_hash[0..4].copy_from_slice(&seq.saturating_sub(1).to_be_bytes());
    let mut hdr = LedgerHeader {
        ledger_seq: seq,
        drops,
        parent_hash,
        tx_hash,
        account_hash,
        parent_close_time: close_time.saturating_sub(4),
        close_time,
        close_time_resolution: 10,
        close_flags,
        hash: [0u8; 32],
        validated: true,
        accepted: true,
    };
    hdr.update_hash();
    hdr.encode_raw(false)
}

/// Asserts no `.tmp` files remain in `dir`.
fn assert_no_tmp_files(dir: &Path) {
    let mut orphans = Vec::new();
    for entry in fs::read_dir(dir).expect("read store dir") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".tmp") {
            orphans.push(name.into_owned());
        }
    }
    assert!(
        orphans.is_empty(),
        "orphan .tmp files left behind in {}: {:?}",
        dir.display(),
        orphans
    );
}

/// Pure in-memory reference model for `FlatState`.
#[derive(Clone, Debug)]
struct ReferenceModel {
    /// Current state map at the latest committed ledger.
    state: BTreeMap<Key, Vec<u8>>,
    /// Latest committed sequence (0 when empty).
    latest_seq: u32,
    /// Latest committed root hash.
    latest_root: Hash,
    /// Latest committed header bytes (None when empty).
    latest_header: Option<Vec<u8>>,
    /// Retained history: `(seq, root_hash, header_bytes, state_snapshot)`.
    /// Mirrors `FlatState`'s `VecDeque<Version>` retention window (including same-seq replacements).
    history: Vec<(u32, Hash, Vec<u8>, BTreeMap<Key, Vec<u8>>)>,
    retention: usize,
}

impl ReferenceModel {
    fn new(retention: u32) -> Self {
        Self {
            state: BTreeMap::new(),
            latest_seq: 0,
            latest_root: [0u8; 32],
            latest_header: None,
            history: Vec::new(),
            retention: retention.max(1) as usize,
        }
    }

    fn apply_changes(&mut self, changes: &[(Key, Option<Vec<u8>>)]) -> Hash {
        for (k, v) in changes {
            match v {
                Some(blob) => {
                    self.state.insert(*k, blob.clone());
                }
                None => {
                    self.state.remove(k);
                }
            }
        }
        reference_root_hash(&self.state)
    }

    fn commit(&mut self, seq: u32, root: Hash, header: Vec<u8>) {
        self.latest_seq = seq;
        self.latest_root = root;
        self.latest_header = Some(header.clone());
        self.history.push((seq, root, header, self.state.clone()));
        while self.history.len() > self.retention {
            self.history.remove(0);
        }
    }

    fn reset_to_bulk(&mut self, seq: u32, entries: &[(Key, Vec<u8>)], header: Vec<u8>) -> Hash {
        self.state.clear();
        for (k, v) in entries {
            self.state.insert(*k, v.clone());
        }
        let root = reference_root_hash(&self.state);
        self.history.clear();
        self.commit(seq, root, header);
        root
    }

    /// Returns the canonical (most recent) retained entry for `seq`, if still retained.
    fn retained_at(&self, seq: u32) -> Option<&(u32, Hash, Vec<u8>, BTreeMap<Key, Vec<u8>>)> {
        self.history.iter().rev().find(|(s, _, _, _)| *s == seq)
    }
}

/// Checks full equivalence between `store` and `model`, plus `verify_all()`.
fn assert_matches_model(store: &FlatState, model: &ReferenceModel, universe: &[Key]) {
    assert_eq!(store.latest_seq(), model.latest_seq, "latest_seq mismatch");
    assert_eq!(store.root_hash(), model.latest_root, "root_hash mismatch");
    assert_eq!(
        store.live_leaf_count(),
        model.state.len(),
        "live_leaf_count mismatch"
    );

    if let Some(expected_hdr) = &model.latest_header {
        assert_eq!(
            store.header_at(model.latest_seq),
            Some(expected_hdr.as_slice()),
            "latest canonical header mismatch at seq {}",
            model.latest_seq
        );
    } else {
        assert!(store.header_at(0).is_none());
    }

    // Check every key in the universe (both present and deleted/absent).
    for k in universe {
        let actual = store.get(k).expect("store.get");
        let expected = model.state.get(k).cloned();
        assert_eq!(actual, expected, "value mismatch for key {:02x?}", &k[..4]);
    }

    // Check `succ` ordering matches BTreeMap ordering.
    let mut cursor = [0u8; 32];
    let mut collected = Vec::new();
    if let Some(v) = store.get(&cursor).expect("get zero key") {
        collected.push((cursor, v));
    }
    while let Some(next_k) = store.try_succ(&cursor, None).expect("try_succ") {
        let v = store
            .get(&next_k)
            .expect("get succ key")
            .expect("succ key must exist");
        collected.push((next_k, v));
        cursor = next_k;
    }
    let expected_ordered: Vec<(Key, Vec<u8>)> = model
        .state
        .iter()
        .map(|(k, v)| (*k, v.clone()))
        .collect();
    assert_eq!(collected, expected_ordered, "succ() traversal mismatch");

    // Check latest snapshot consistency.
    if model.latest_seq > 0 {
        let snap = store.snapshot().expect("latest snapshot");
        assert_eq!(snap.seq(), model.latest_seq);
        assert_eq!(snap.root_hash(), model.latest_root);
        assert_eq!(
            snap.header(),
            model.latest_header.as_deref().unwrap_or(&[])
        );
        let mut visited = Vec::new();
        snap.visit_leaves(|k, v| {
            visited.push((k, v));
            Ok(())
        })
        .expect("visit_leaves");
        assert_eq!(visited, expected_ordered, "snapshot visit_leaves mismatch");
    }

    // Check retained historical versions (unique sequences in model.history).
    let mut checked_seqs = Vec::new();
    for (seq, _, _, _) in model.history.iter().rev() {
        if checked_seqs.contains(seq) {
            continue;
        }
        checked_seqs.push(*seq);
        let (_, exp_root, exp_hdr, exp_state) = model.retained_at(*seq).unwrap();
        assert_eq!(
            store.root_at(*seq),
            Some(*exp_root),
            "root_at({seq}) mismatch"
        );
        assert_eq!(
            store.header_at(*seq),
            Some(exp_hdr.as_slice()),
            "header_at({seq}) mismatch"
        );
        for k in universe {
            assert_eq!(
                store.get_at(*seq, k).expect("get_at"),
                exp_state.get(k).cloned(),
                "get_at({seq}) mismatch"
            );
        }
    }

    // Full cryptographic & structural integrity check.
    store.verify_all().expect("verify_all failed");
}

// ---- Strategies -------------------------------------------------------------

#[derive(Clone, Debug)]
struct DeltaOp {
    slot: u8,
    value: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
struct HeaderMeta {
    drops: u64,
    close_time: u32,
    tx_seed: u8,
    close_flags: u8,
}

fn arb_delta() -> impl Strategy<Value = Vec<DeltaOp>> {
    prop::collection::vec(
        (
            0u8..KEY_UNIVERSE_SIZE as u8,
            prop_oneof![
                3 => prop::collection::vec(any::<u8>(), 1..=48).prop_map(Some),
                2 => Just(None),
            ],
        )
            .prop_map(|(slot, value)| DeltaOp { slot, value }),
        0..=8,
    )
}

fn arb_header_meta() -> impl Strategy<Value = HeaderMeta> {
    (
        1_000_000u64..100_000_000_000u64,
        700_000_000u32..800_000_000u32,
        any::<u8>(),
        prop_oneof![Just(0u8), Just(1u8)],
    )
        .prop_map(|(drops, close_time, tx_seed, close_flags)| HeaderMeta {
            drops,
            close_time,
            tx_seed,
            close_flags,
        })
}

fn materialize_changes(ops: &[DeltaOp]) -> Vec<(Key, Option<Vec<u8>>)> {
    // Deduplicate by key (last write wins) because apply_ledger rejects duplicate keys.
    let mut map: BTreeMap<Key, Option<Vec<u8>>> = BTreeMap::new();
    for op in ops {
        map.insert(key_for_slot(op.slot), op.value.clone());
    }
    map.into_iter().collect()
}

#[derive(Clone, Debug)]
enum StatefulOp {
    ApplyLedger {
        delta: Vec<DeltaOp>,
        meta: HeaderMeta,
    },
    ReplaceLatestWithDelta {
        delta: Vec<DeltaOp>,
        meta: HeaderMeta,
    },
    /// Same `(seq, root)` replacement with mutated header metadata (`drops`, `close_time`, `tx_hash`, `close_flags`).
    ReplaceLatestHeaderOnly {
        meta: HeaderMeta,
    },
    Checkpoint,
    CloseAndReopen,
    DropAndReopen,
}

fn arb_stateful_op() -> impl Strategy<Value = StatefulOp> {
    prop_oneof![
        5 => (arb_delta(), arb_header_meta()).prop_map(|(delta, meta)| StatefulOp::ApplyLedger { delta, meta }),
        2 => (arb_delta(), arb_header_meta()).prop_map(|(delta, meta)| StatefulOp::ReplaceLatestWithDelta { delta, meta }),
        2 => arb_header_meta().prop_map(|meta| StatefulOp::ReplaceLatestHeaderOnly { meta }),
        2 => Just(StatefulOp::Checkpoint),
        2 => Just(StatefulOp::CloseAndReopen),
        2 => Just(StatefulOp::DropAndReopen),
    ]
}

#[derive(Clone, Debug)]
enum CompactionOp {
    ApplyLedger {
        delta: Vec<DeltaOp>,
        meta: HeaderMeta,
    },
    ReplaceLatestHeaderOnly {
        meta: HeaderMeta,
    },
    CompactSync {
        force_all: bool,
    },
    /// Full 3-phase compaction with optional interleaved ledger commits between phases.
    CompactThreePhase {
        force_all: bool,
        interleave_after_execute: Option<(Vec<DeltaOp>, HeaderMeta)>,
        interleave_after_prepare: Option<(Vec<DeltaOp>, HeaderMeta)>,
        interleave_header_only_after_tmp: Option<HeaderMeta>,
    },
    /// Abort after `CompactionJob::execute()` (leaves unreferenced output segments on disk) and reopen.
    AbortAfterExecuteAndReopen,
    /// Abort after `prepare_compaction_commit()` and reopen.
    AbortAfterPrepareAndReopen,
    /// Abort after `write_checkpoint_tmp()` (leaves `checkpoint.tmp` on disk) and reopen.
    AbortAfterWriteTmpAndReopen,
    Checkpoint,
    CloseAndReopen,
}

fn arb_compaction_op() -> impl Strategy<Value = CompactionOp> {
    prop_oneof![
        5 => (arb_delta(), arb_header_meta()).prop_map(|(delta, meta)| CompactionOp::ApplyLedger { delta, meta }),
        2 => arb_header_meta().prop_map(|meta| CompactionOp::ReplaceLatestHeaderOnly { meta }),
        2 => any::<bool>().prop_map(|force_all| CompactionOp::CompactSync { force_all }),
        3 => (
            any::<bool>(),
            prop::option::of((arb_delta(), arb_header_meta())),
            prop::option::of((arb_delta(), arb_header_meta())),
            prop::option::of(arb_header_meta()),
        ).prop_map(|(force_all, a, b, c)| CompactionOp::CompactThreePhase {
            force_all,
            interleave_after_execute: a,
            interleave_after_prepare: b,
            interleave_header_only_after_tmp: c,
        }),
        2 => Just(CompactionOp::AbortAfterExecuteAndReopen),
        2 => Just(CompactionOp::AbortAfterPrepareAndReopen),
        2 => Just(CompactionOp::AbortAfterWriteTmpAndReopen),
        1 => Just(CompactionOp::Checkpoint),
        2 => Just(CompactionOp::CloseAndReopen),
    ]
}

fn make_config(dir: &Path, retention: u32, sync: SyncMode, hash_index: HashIndexMode) -> FlatStateConfig {
    FlatStateConfig {
        dir: dir.to_path_buf(),
        retention,
        sync,
        segment_bytes: 4096, // Minimum clamped segment size to force multi-segment rolls & compaction.
        hash_index,
        checkpoint_every: 0,
        record_cache_capacity: 256,
    }
}

fn commit_apply(
    store: &mut FlatState,
    model: &mut ReferenceModel,
    delta: &[DeltaOp],
    meta: &HeaderMeta,
) {
    let seq = model.latest_seq + 1;
    let changes = materialize_changes(delta);
    let expected_root = model.apply_changes(&changes);
    let header = encode_ledger_header(
        seq,
        expected_root,
        meta.drops,
        meta.close_time,
        meta.tx_seed,
        meta.close_flags,
    );
    let actual_root = store
        .apply_ledger(seq, &header, &changes)
        .expect("apply_ledger");
    assert_eq!(actual_root, expected_root, "apply_ledger root mismatch");
    model.commit(seq, actual_root, header);
}

fn commit_replace_delta(
    store: &mut FlatState,
    model: &mut ReferenceModel,
    delta: &[DeltaOp],
    meta: &HeaderMeta,
) {
    if model.latest_seq == 0 {
        commit_apply(store, model, delta, meta);
        return;
    }
    let seq = model.latest_seq;
    let changes = materialize_changes(delta);
    let expected_root = model.apply_changes(&changes);
    let header = encode_ledger_header(
        seq,
        expected_root,
        meta.drops,
        meta.close_time,
        meta.tx_seed,
        meta.close_flags,
    );
    let actual_root = store
        .replace_latest_ledger(seq, &header, &changes)
        .expect("replace_latest_ledger");
    assert_eq!(
        actual_root, expected_root,
        "replace_latest_ledger root mismatch"
    );
    model.commit(seq, actual_root, header);
}

fn commit_replace_header_only(
    store: &mut FlatState,
    model: &mut ReferenceModel,
    meta: &HeaderMeta,
) {
    if model.latest_seq == 0 {
        return;
    }
    let seq = model.latest_seq;
    let root = model.latest_root;
    let header = encode_ledger_header(
        seq,
        root,
        meta.drops,
        meta.close_time,
        meta.tx_seed,
        meta.close_flags,
    );
    let actual_root = store
        .replace_latest_ledger(seq, &header, &[])
        .expect("replace_latest_ledger (same seq & root, different header)");
    assert_eq!(actual_root, root);
    model.commit(seq, actual_root, header);
}

// ---- Property Tests ---------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// 1. Stateful ledger & replacement sequence model (`SyncMode::Never`):
    /// Exercises `apply_ledger`, `replace_latest_ledger` (both state-mutating and
    /// same `(seq, root)` header-only metadata replacements), `checkpoint`,
    /// ordinary clean `close()` + reopen, and unclosed process-drop (`drop(store)`
    /// without `close()`) journal replay against a pure in-memory reference model +
    /// `xrpl_shamap::SHAMap`. (Runs under `SyncMode::Never`; `SyncMode::PerLedger`
    /// durability is tested separately in `prop_bonneville_durable_sync_and_bulk_load_lifecycle`.)
    #[test]
    fn prop_bonneville_stateful_ledger_and_replacement_model(
        retention in 1u32..=8,
        hash_index in prop_oneof![
            Just(HashIndexMode::Off),
            Just(HashIndexMode::Recent),
            Just(HashIndexMode::Full),
        ],
        ops in prop::collection::vec(arb_stateful_op(), 1..=20),
    ) {
        let dir = TempDir::new("stateful");
        let universe = all_universe_keys();
        let cfg = make_config(dir.path(), retention, SyncMode::Never, hash_index);
        let mut store = FlatState::create(cfg.clone()).expect("create store");
        let mut model = ReferenceModel::new(retention);

        for op in ops {
            match op {
                StatefulOp::ApplyLedger { delta, meta } => {
                    commit_apply(&mut store, &mut model, &delta, &meta);
                }
                StatefulOp::ReplaceLatestWithDelta { delta, meta } => {
                    commit_replace_delta(&mut store, &mut model, &delta, &meta);
                }
                StatefulOp::ReplaceLatestHeaderOnly { meta } => {
                    commit_replace_header_only(&mut store, &mut model, &meta);
                }
                StatefulOp::Checkpoint => {
                    store.checkpoint().expect("checkpoint");
                    assert_no_tmp_files(dir.path());
                }
                StatefulOp::CloseAndReopen => {
                    store.close().expect("close");
                    assert_no_tmp_files(dir.path());
                    store = FlatState::open(cfg.clone()).expect("reopen after close");
                    assert_no_tmp_files(dir.path());
                }
                StatefulOp::DropAndReopen => {
                    drop(store);
                    store = FlatState::open(cfg.clone()).expect("reopen after drop");
                    assert_no_tmp_files(dir.path());
                }
            }
            assert_matches_model(&store, &model, &universe);
        }

        store.close().expect("final close");
        assert_no_tmp_files(dir.path());
        let reopened = FlatState::open(cfg).expect("final reopen");
        assert_no_tmp_files(dir.path());
        assert_matches_model(&reopened, &model, &universe);
    }

    /// 2. Compaction prepare/commit & mid-phase abort atomicity (`SyncMode::Never`):
    /// Exercises sync compaction, 3-phase background compaction with interleaved
    /// ledger applies and header-only replacements, ordinary clean `close()` + reopen,
    /// and unclosed process-drop mid-compaction aborts at every phase (after execute,
    /// after prepare, after write_checkpoint_tmp) + journal-replay reopen.
    /// Asserts zero orphan `.tmp` files, canonical header & root, and `verify_all()`.
    #[test]
    fn prop_bonneville_compaction_lifecycle_and_abort_atomicity(
        retention in 1u32..=6,
        ops in prop::collection::vec(arb_compaction_op(), 1..=16),
    ) {
        let dir = TempDir::new("compact");
        let universe = all_universe_keys();
        let cfg = make_config(dir.path(), retention, SyncMode::Never, HashIndexMode::Recent);
        let mut store = FlatState::create(cfg.clone()).expect("create store");
        let mut model = ReferenceModel::new(retention);

        for op in ops {
            match op {
                CompactionOp::ApplyLedger { delta, meta } => {
                    commit_apply(&mut store, &mut model, &delta, &meta);
                }
                CompactionOp::ReplaceLatestHeaderOnly { meta } => {
                    commit_replace_header_only(&mut store, &mut model, &meta);
                }
                CompactionOp::CompactSync { force_all } => {
                    let opts = CompactOptions {
                        force_all,
                        ..CompactOptions::default()
                    };
                    store.compact_with(opts).expect("compact_with");
                    assert_no_tmp_files(dir.path());
                }
                CompactionOp::CompactThreePhase {
                    force_all,
                    interleave_after_execute,
                    interleave_after_prepare,
                    interleave_header_only_after_tmp,
                } => {
                    let opts = CompactOptions {
                        force_all,
                        ..CompactOptions::default()
                    };
                    if let Some(job) = store.begin_compaction(opts).expect("begin_compaction") {
                        let output = job.execute().expect("compaction execute");
                        if let Some((delta, meta)) = interleave_after_execute {
                            commit_apply(&mut store, &mut model, &delta, &meta);
                        }
                        let pending = store
                            .prepare_compaction_commit(output)
                            .expect("prepare_compaction_commit");
                        if let Some((delta, meta)) = interleave_after_prepare {
                            commit_apply(&mut store, &mut model, &delta, &meta);
                        }
                        pending.write_checkpoint_tmp().expect("write_checkpoint_tmp");
                        if let Some(meta) = interleave_header_only_after_tmp {
                            commit_replace_header_only(&mut store, &mut model, &meta);
                        }
                        store
                            .finalize_compaction_commit(pending)
                            .expect("finalize_compaction_commit");
                        assert_no_tmp_files(dir.path());
                    }
                }
                CompactionOp::AbortAfterExecuteAndReopen => {
                    let opts = CompactOptions {
                        force_all: true,
                        ..CompactOptions::default()
                    };
                    if let Some(job) = store.begin_compaction(opts).expect("begin_compaction") {
                        let output = job.execute().expect("execute before abort");
                        // Drop output without committing, then simulate unclosed process-drop & journal-replay reopen.
                        drop(output);
                        drop(store);
                        store = FlatState::open(cfg.clone()).expect("reopen after execute abort");
                        assert_no_tmp_files(dir.path());
                    }
                }
                CompactionOp::AbortAfterPrepareAndReopen => {
                    let opts = CompactOptions {
                        force_all: true,
                        ..CompactOptions::default()
                    };
                    if let Some(job) = store.begin_compaction(opts).expect("begin_compaction") {
                        let output = job.execute().expect("execute");
                        let pending = store
                            .prepare_compaction_commit(output)
                            .expect("prepare before abort");
                        // Abort before write_checkpoint_tmp / finalize; drop both and reopen.
                        drop(pending);
                        drop(store);
                        store = FlatState::open(cfg.clone()).expect("reopen after prepare abort");
                        assert_no_tmp_files(dir.path());
                    }
                }
                CompactionOp::AbortAfterWriteTmpAndReopen => {
                    let opts = CompactOptions {
                        force_all: true,
                        ..CompactOptions::default()
                    };
                    if let Some(job) = store.begin_compaction(opts).expect("begin_compaction") {
                        let output = job.execute().expect("execute");
                        let pending = store
                            .prepare_compaction_commit(output)
                            .expect("prepare");
                        pending
                            .write_checkpoint_tmp()
                            .expect("write_checkpoint_tmp before abort");
                        // `checkpoint.tmp` is now on disk, but finalize never ran.
                        drop(pending);
                        drop(store);
                        store = FlatState::open(cfg.clone()).expect("reopen after write_tmp abort");
                        assert_no_tmp_files(dir.path());
                    }
                }
                CompactionOp::Checkpoint => {
                    store.checkpoint().expect("checkpoint");
                    assert_no_tmp_files(dir.path());
                }
                CompactionOp::CloseAndReopen => {
                    store.close().expect("close");
                    assert_no_tmp_files(dir.path());
                    store = FlatState::open(cfg.clone()).expect("reopen");
                    assert_no_tmp_files(dir.path());
                }
            }
            assert_matches_model(&store, &model, &universe);
        }

        // Final reopen check.
        store.close().expect("final close");
        assert_no_tmp_files(dir.path());
        let reopened = FlatState::open(cfg).expect("final reopen");
        assert_no_tmp_files(dir.path());
        assert_matches_model(&reopened, &model, &universe);
    }

    /// 3. Key/value persistence, tombstone/deletion consistency, and log-rebuild recovery
    /// (`SyncMode::Never`):
    /// Applies heavy insert/update/delete churn across multiple small segments,
    /// compacts, checkpoints, and tests both unclosed process-drop journal replay
    /// (with `checkpoint.bin` intact) AND checkpoint-missing full log-scan rebuild
    /// (`checkpoint.bin` removed before `open`).
    #[test]
    fn prop_bonneville_persistence_deletions_and_log_rebuild(
        retention in 1u32..=5,
        deltas in prop::collection::vec((arb_delta(), arb_header_meta()), 2..=18),
        compact_at in prop::collection::vec(any::<bool>(), 2..=18),
        drop_ckpt_before_final_open in any::<bool>(),
    ) {
        let dir = TempDir::new("persist");
        let universe = all_universe_keys();
        let cfg = make_config(dir.path(), retention, SyncMode::Never, HashIndexMode::Recent);
        let mut store = FlatState::create(cfg.clone()).expect("create store");
        let mut model = ReferenceModel::new(retention);

        for (i, (delta, meta)) in deltas.iter().enumerate() {
            commit_apply(&mut store, &mut model, delta, meta);
            if *compact_at.get(i).unwrap_or(&false) {
                store
                    .compact_with(CompactOptions {
                        force_all: i % 2 == 0,
                        ..CompactOptions::default()
                    })
                    .expect("compact_with");
                assert_no_tmp_files(dir.path());
            }
            if i % 4 == 3 {
                store.checkpoint().expect("checkpoint");
                assert_no_tmp_files(dir.path());
            }
            assert_matches_model(&store, &model, &universe);
        }

        drop(store);

        // Optionally delete `checkpoint.bin` to exercise the full log-scan rebuild path
        // (verifying tombstone retention/dropping never resurrects deleted keys).
        if drop_ckpt_before_final_open {
            let ckpt = dir.path().join("checkpoint.bin");
            if ckpt.exists() {
                fs::remove_file(&ckpt).expect("remove checkpoint.bin");
            }
        }

        let reopened = FlatState::open(cfg).expect("reopen");
        assert_no_tmp_files(dir.path());

        // After a log rebuild, the latest ledger (and any undo-restored ledgers) must
        // match the reference model's latest state, root, and header exactly.
        assert_eq!(reopened.latest_seq(), model.latest_seq);
        assert_eq!(reopened.root_hash(), model.latest_root);
        assert_eq!(
            reopened.header_at(model.latest_seq),
            model.latest_header.as_deref()
        );
        for k in &universe {
            assert_eq!(
                reopened.get(k).expect("reopened.get"),
                model.state.get(k).cloned(),
                "persistence/deletion mismatch after reopen (log_rebuild={drop_ckpt_before_final_open})"
            );
        }
        reopened.verify_all().expect("verify_all after reopen");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(12))]

    /// 4. Durable `SyncMode::PerLedger` + `bulk_load` / `reseed_bulk_load` lifecycle:
    /// Exercises durable `fsync` paths (`SyncMode::PerLedger`) across `bulk_load`,
    /// `reseed_bulk_load`, subsequent `apply_ledger`, `replace_latest_ledger`,
    /// unclosed process-drop (`drop(store)`) + journal-replay reopen (both before
    /// and after compaction), `compact_with`, and ordinary clean `close()` + reopen.
    #[test]
    fn prop_bonneville_durable_sync_and_bulk_load_lifecycle(
        init_delta in arb_delta(),
        init_meta in arb_header_meta(),
        reseed_delta in arb_delta(),
        reseed_meta in arb_header_meta(),
        followups in prop::collection::vec((arb_delta(), arb_header_meta()), 1..=6),
        replace_meta in arb_header_meta(),
    ) {
        let dir = TempDir::new("durable");
        let universe = all_universe_keys();
        let cfg = make_config(dir.path(), 4, SyncMode::PerLedger, HashIndexMode::Recent);
        let mut store = FlatState::create(cfg.clone()).expect("create durable store");
        let mut model = ReferenceModel::new(4);

        // Initial bulk_load at seq 10.
        let init_entries: Vec<(Key, Vec<u8>)> = materialize_changes(&init_delta)
            .into_iter()
            .filter_map(|(k, v)| v.map(|b| (k, b)))
            .collect();
        let mut init_map = BTreeMap::new();
        for (k, v) in &init_entries {
            init_map.insert(*k, v.clone());
        }
        let init_root = reference_root_hash(&init_map);
        let init_hdr = encode_ledger_header(
            10,
            init_root,
            init_meta.drops,
            init_meta.close_time,
            init_meta.tx_seed,
            init_meta.close_flags,
        );
        let actual_root = store
            .bulk_load(10, &init_hdr, init_entries.clone().into_iter())
            .expect("bulk_load");
        assert_eq!(actual_root, init_root);
        model.reset_to_bulk(10, &init_entries, init_hdr);
        assert_no_tmp_files(dir.path());
        assert_matches_model(&store, &model, &universe);

        // Reseed bulk_load at seq 20.
        let reseed_entries: Vec<(Key, Vec<u8>)> = materialize_changes(&reseed_delta)
            .into_iter()
            .filter_map(|(k, v)| v.map(|b| (k, b)))
            .collect();
        let mut reseed_map = BTreeMap::new();
        for (k, v) in &reseed_entries {
            reseed_map.insert(*k, v.clone());
        }
        let reseed_root = reference_root_hash(&reseed_map);
        let reseed_hdr = encode_ledger_header(
            20,
            reseed_root,
            reseed_meta.drops,
            reseed_meta.close_time,
            reseed_meta.tx_seed,
            reseed_meta.close_flags,
        );
        let actual_reseed_root = store
            .reseed_bulk_load(20, &reseed_hdr, reseed_entries.clone().into_iter())
            .expect("reseed_bulk_load");
        assert_eq!(actual_reseed_root, reseed_root);
        model.reset_to_bulk(20, &reseed_entries, reseed_hdr);
        assert_no_tmp_files(dir.path());
        assert_matches_model(&store, &model, &universe);

        // Apply follow-up ledgers and same-(seq, root) header replacement, then exercise
        // unclosed process-drop + journal-replay reopen under `SyncMode::PerLedger`
        // (before compaction, while uncompacted journal deltas are live).
        for (delta, meta) in &followups {
            commit_apply(&mut store, &mut model, delta, meta);
        }
        commit_replace_header_only(&mut store, &mut model, &replace_meta);
        assert_matches_model(&store, &model, &universe);

        drop(store);
        let mut store = FlatState::open(cfg.clone()).expect("durable reopen after unclosed drop");
        assert_no_tmp_files(dir.path());
        assert_matches_model(&store, &model, &universe);

        // Compact under SyncMode::PerLedger, then test another unclosed drop + reopen.
        store
            .compact_with(CompactOptions {
                force_all: true,
                ..CompactOptions::default()
            })
            .expect("durable compact");
        assert_no_tmp_files(dir.path());
        assert_matches_model(&store, &model, &universe);

        drop(store);
        let store = FlatState::open(cfg.clone()).expect("durable reopen after compact drop");
        assert_no_tmp_files(dir.path());
        assert_matches_model(&store, &model, &universe);

        // Finally verify ordinary clean close() + reopen under SyncMode::PerLedger.
        store.close().expect("durable close");
        assert_no_tmp_files(dir.path());
        let reopened = FlatState::open(cfg).expect("durable reopen after clean close");
        assert_no_tmp_files(dir.path());
        assert_matches_model(&reopened, &model, &universe);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// 5. Interleaved 3-phase compaction + unclosed process-drop journal replay +
    /// same-(seq, root) header-only replacements + `preview_root_at` oracle check
    /// (`SyncMode::Never`):
    /// Exercises:
    /// - `apply_ledger` / `replace_latest_ledger` interleaved after `prepare_compaction_commit`
    ///   and after `write_checkpoint_tmp`,
    /// - unclosed process-drop (`drop(store)` without `close()`) + journal-replay reopen
    ///   both WITH and WITHOUT `finalize_compaction_commit`, followed by ordinary clean
    ///   `close()` + reopen,
    /// - `preview_root_at` agreement with `apply_ledger` and `SHAMap`.
    #[test]
    fn prop_bonneville_interleaved_compaction_drop_replay_and_preview_oracle(
        retention in 1u32..=6,
        seed_ops in prop::collection::vec((arb_delta(), arb_header_meta()), 2..=6),
        after_prepare_delta in prop::option::of((arb_delta(), arb_header_meta())),
        after_prepare_header_replace in prop::option::of(arb_header_meta()),
        after_tmp_delta in prop::option::of((arb_delta(), arb_header_meta())),
        after_tmp_header_replace in prop::option::of(arb_header_meta()),
        do_finalize in any::<bool>(),
        post_reopen_delta in arb_delta(),
        post_reopen_meta in arb_header_meta(),
    ) {
        let dir = TempDir::new("interleave_crash");
        let universe = all_universe_keys();
        let cfg = make_config(dir.path(), retention, SyncMode::Never, HashIndexMode::Full);
        let mut store = FlatState::create(cfg.clone()).expect("create store");
        let mut model = ReferenceModel::new(retention);

        for (delta, meta) in &seed_ops {
            let changes = materialize_changes(delta);
            if model.latest_seq > 0 {
                let preview = store
                    .preview_root_at(model.latest_seq, &changes)
                    .expect("preview_root_at")
                    .expect("latest_seq must be retained");
                let mut tmp_state = model.state.clone();
                for (k, v) in &changes {
                    match v {
                        Some(b) => {
                            tmp_state.insert(*k, b.clone());
                        }
                        None => {
                            tmp_state.remove(k);
                        }
                    }
                }
                assert_eq!(preview, reference_root_hash(&tmp_state), "preview_root_at mismatch");
            }
            commit_apply(&mut store, &mut model, delta, meta);
        }

        let opts = CompactOptions {
            force_all: true,
            ..CompactOptions::default()
        };
        if let Some(job) = store.begin_compaction(opts).expect("begin_compaction") {
            let output = job.execute().expect("execute");
            let pending = store
                .prepare_compaction_commit(output)
                .expect("prepare_compaction_commit");

            if let Some((delta, meta)) = &after_prepare_delta {
                commit_apply(&mut store, &mut model, delta, meta);
            }
            if let Some(meta) = &after_prepare_header_replace {
                commit_replace_header_only(&mut store, &mut model, meta);
            }

            pending.write_checkpoint_tmp().expect("write_checkpoint_tmp");

            if let Some((delta, meta)) = &after_tmp_delta {
                commit_apply(&mut store, &mut model, delta, meta);
            }
            if let Some(meta) = &after_tmp_header_replace {
                commit_replace_header_only(&mut store, &mut model, meta);
            }

            if do_finalize {
                store
                    .finalize_compaction_commit(pending)
                    .expect("finalize_compaction_commit");
                assert_no_tmp_files(dir.path());
            } else {
                drop(pending);
            }
        }

        // Unclosed process-drop (no close/checkpoint) and journal-replay reopen.
        drop(store);
        let mut reopened = FlatState::open(cfg.clone()).expect("reopen after interleaved compaction");
        assert_no_tmp_files(dir.path());
        assert_matches_model(&reopened, &model, &universe);

        // Verify by-hash index serves the latest non-empty root after recovery.
        if !model.state.is_empty() {
            let root_wire = reopened
                .node_by_hash(&model.latest_root)
                .expect("node_by_hash");
            assert!(
                root_wire.is_some(),
                "HashIndexMode::Full must index latest root after recovery"
            );
        }

        // Verify the reopened store accepts further commits and cleanly closes/reopens.
        commit_apply(&mut reopened, &mut model, &post_reopen_delta, &post_reopen_meta);
        assert_matches_model(&reopened, &model, &universe);
        reopened.close().expect("final close");
        assert_no_tmp_files(dir.path());
        let final_store = FlatState::open(cfg).expect("final reopen");
        assert_no_tmp_files(dir.path());
        assert_matches_model(&final_store, &model, &universe);
    }
}

/// Deterministic test (not gated by `if let Some(job)`) guaranteeing that EVERY
/// 3-phase compaction stage (`begin_compaction` -> `execute` ->
/// `prepare_compaction_commit` -> `write_checkpoint_tmp` ->
/// `finalize_compaction_commit`) AND every mid-phase abort + unclosed-drop reopen
/// actually executes, explicitly asserting `job.is_some()` at every step.
#[test]
fn test_bonneville_three_phase_compaction_and_aborts_guaranteed_execution() {
    let dir = TempDir::new("three_phase_deterministic");
    let universe = all_universe_keys();
    let cfg = make_config(dir.path(), 4, SyncMode::PerLedger, HashIndexMode::Full);
    let mut store = FlatState::create(cfg.clone()).expect("create store");
    let mut model = ReferenceModel::new(4);

    // Seed multiple ledgers with churn across small 4 KiB segments so compaction
    // always has real source segments to compact.
    for round in 0u8..6 {
        let delta: Vec<DeltaOp> = (0u8..12)
            .map(|i| {
                let slot = (i + round * 3) % (KEY_UNIVERSE_SIZE as u8);
                let value = if round >= 2 && i % 4 == 0 {
                    None
                } else {
                    Some(vec![round.wrapping_mul(19).wrapping_add(i); 64])
                };
                DeltaOp { slot, value }
            })
            .collect();
        let meta = HeaderMeta {
            drops: 50_000_000_000 - u64::from(round) * 10,
            close_time: 750_000_000 + u32::from(round) * 4,
            tx_seed: round,
            close_flags: 0,
        };
        commit_apply(&mut store, &mut model, &delta, &meta);
    }
    assert_matches_model(&store, &model, &universe);

    let force_opts = CompactOptions {
        force_all: true,
        ..CompactOptions::default()
    };

    // Phase abort 1: abort after `execute()` + unclosed process-drop + reopen.
    {
        let job = store
            .begin_compaction(force_opts.clone())
            .expect("begin_compaction (abort after execute)");
        assert!(
            job.is_some(),
            "begin_compaction must return Some(job) before execute-abort"
        );
        let output = job.unwrap().execute().expect("execute (abort 1)");
        drop(output);
        drop(store);
        store = FlatState::open(cfg.clone()).expect("reopen after execute abort");
        assert_no_tmp_files(dir.path());
        assert_matches_model(&store, &model, &universe);
    }

    // Phase abort 2: abort after `prepare_compaction_commit()` + unclosed process-drop + reopen.
    {
        let job = store
            .begin_compaction(force_opts.clone())
            .expect("begin_compaction (abort after prepare)");
        assert!(
            job.is_some(),
            "begin_compaction must return Some(job) before prepare-abort"
        );
        let output = job.unwrap().execute().expect("execute (abort 2)");
        let pending = store
            .prepare_compaction_commit(output)
            .expect("prepare_compaction_commit (abort 2)");
        drop(pending);
        drop(store);
        store = FlatState::open(cfg.clone()).expect("reopen after prepare abort");
        assert_no_tmp_files(dir.path());
        assert_matches_model(&store, &model, &universe);
    }

    // Phase abort 3: abort after `write_checkpoint_tmp()` (verifying `checkpoint.tmp`
    // exists on disk) + unclosed process-drop + reopen.
    {
        let job = store
            .begin_compaction(force_opts.clone())
            .expect("begin_compaction (abort after write_checkpoint_tmp)");
        assert!(
            job.is_some(),
            "begin_compaction must return Some(job) before write_checkpoint_tmp-abort"
        );
        let output = job.unwrap().execute().expect("execute (abort 3)");
        let pending = store
            .prepare_compaction_commit(output)
            .expect("prepare_compaction_commit (abort 3)");
        pending
            .write_checkpoint_tmp()
            .expect("write_checkpoint_tmp (abort 3)");
        assert!(
            dir.path().join("checkpoint.tmp").exists(),
            "checkpoint.tmp must exist on disk immediately after write_checkpoint_tmp"
        );
        drop(pending);
        drop(store);
        store = FlatState::open(cfg.clone()).expect("reopen after write_checkpoint_tmp abort");
        assert_no_tmp_files(dir.path());
        assert_matches_model(&store, &model, &universe);
    }

    // Full 3-phase compaction commit with interleaved writes between every stage,
    // followed by both unclosed-drop journal replay and ordinary clean close() + reopen.
    {
        let job = store
            .begin_compaction(force_opts)
            .expect("begin_compaction (full 3-phase)");
        assert!(
            job.is_some(),
            "begin_compaction must return Some(job) for full 3-phase commit"
        );
        let output = job.unwrap().execute().expect("execute (full 3-phase)");

        commit_apply(
            &mut store,
            &mut model,
            &[
                DeltaOp {
                    slot: 2,
                    value: Some(vec![0xBB; 36]),
                },
                DeltaOp {
                    slot: 3,
                    value: None,
                },
            ],
            &HeaderMeta {
                drops: 49_999_998_900,
                close_time: 750_000_200,
                tx_seed: 0x33,
                close_flags: 0,
            },
        );

        let pending = store
            .prepare_compaction_commit(output)
            .expect("prepare_compaction_commit (full 3-phase)");

        commit_apply(
            &mut store,
            &mut model,
            &[DeltaOp {
                slot: 4,
                value: Some(vec![0xCC; 32]),
            }],
            &HeaderMeta {
                drops: 49_999_998_800,
                close_time: 750_000_204,
                tx_seed: 0x44,
                close_flags: 0,
            },
        );

        pending
            .write_checkpoint_tmp()
            .expect("write_checkpoint_tmp (full 3-phase)");
        assert!(
            dir.path().join("checkpoint.tmp").exists(),
            "checkpoint.tmp must exist before finalize_compaction_commit"
        );

        commit_replace_header_only(
            &mut store,
            &mut model,
            &HeaderMeta {
                drops: 49_999_998_790,
                close_time: 750_000_208,
                tx_seed: 0x55,
                close_flags: 1,
            },
        );

        store
            .finalize_compaction_commit(pending)
            .expect("finalize_compaction_commit (full 3-phase)");
        assert_no_tmp_files(dir.path());
        assert_matches_model(&store, &model, &universe);

        // Unclosed process-drop + reopen after finalized compaction.
        drop(store);
        let reopened_after_drop =
            FlatState::open(cfg.clone()).expect("reopen after finalized compaction drop");
        assert_no_tmp_files(dir.path());
        assert_matches_model(&reopened_after_drop, &model, &universe);

        // Ordinary clean close() + reopen.
        reopened_after_drop.close().expect("clean close");
        assert_no_tmp_files(dir.path());
        let reopened_after_close = FlatState::open(cfg).expect("reopen after clean close");
        assert_no_tmp_files(dir.path());
        assert_matches_model(&reopened_after_close, &model, &universe);
    }
}
