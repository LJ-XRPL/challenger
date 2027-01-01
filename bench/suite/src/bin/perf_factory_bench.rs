//! Deterministic Dual-Mode Performance Factory Benchmark & Parity Harness for Challenger (`xrpl-rs`).
//!
//! Evaluates and strictly isolates BOTH operating modes of Challenger's unified binary:
//! 1. Mode A — Traditional XRPL Mainnet (`ConsensusParms::rippled_modern()` defaults):
//!    - Canonical binary codec serialize / deserialize / signing-serialize / IOU normalization
//!    - 16-way SHAMap state tree insertions, Copy-on-Write (`snapshot`) mutations, Merkle root hashing & proofs
//!    - Tx-Engine execution batch: signed `Payment`, CLOB DEX `OfferCreate` crossing, and XLS-30 `AMMCreate` + AMM swaps
//!    - 5-validator (4/5 quorum) RCPA `ConsensusEngine` rounds + `DisputedTx` avalanche voting (`50 -> 65 -> 70 -> 95%`)
//!    - Deterministic post-state & wire-parity SHA-512Half `state_digest` assertion
//! 2. Mode B — Sub-Second High-TPS Alphanet (`350ms` consensus mode, `[consensus]`):
//!    - High-TPS 2ms micro-batched (`txrr2=0`, `tx_batch_linger=2ms`) parallel Ed25519 signature preverify,
//!      canonical `TxSet` ordering, and adaptive quorum-RTT tx cutover (`tx_cutover_before_close_ms=95ms`)
//!    - Deferred-flush `OpenView` high-throughput tx execution + `TransactionWithMeta` SHAMap + Bonneville commit
//!    - Sub-second `350ms` (`170ms` open + `180ms` establish) 5-validator `ConsensusEngine` rounds with monotonic
//!      idle timer, same-second validation signing (`SeqEnforcer` monotonic seq), and zero `close_time` drift
//!    - Explicit cross-mode isolation check verifying zero mode leakage in either direction!

#![deny(unsafe_op_in_unsafe_fn)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::hint::black_box;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rayon::prelude::*;
use serde::Serialize;
use xrpl_bonneville::{FlatState, FlatStateConfig, SyncMode};
use xrpl_codec::{
    deserialize, field::sf, serialize, serialize_for_signing, set_number_mantissa_scale,
    sign_transaction, verify_transaction_signature, Currency, NumberMantissaScale, STAmount,
    STObject, TransactionType,
};
use xrpl_consensus::{
    canonical_tx_order, ConsensusAction, ConsensusConfig, ConsensusEngine, ConsensusParms,
    ConsensusPhase, DisputedTx, PeerProposal, Proposal, SignedValidation, TxSet, ValidationPayload,
    ValidationTracker,
};
use xrpl_crypto::{
    sha512_half, AccountId, Hash256, KeyType, NodePrivateKey, NodePublicKey, PublicKey, SecretKey,
    Seed,
};
use xrpl_overlay::{OverlayConfig, ProtoMessage, TMTransaction, TMTransactions, TransactionStatus};
use xrpl_shamap::{verify_proof_extract, LedgerHeader, SHAMap, SHAMapDiffKind, SHAMapKind};
use xrpl_tx_engine::{ApplyFlags, FeeSettings, Keylet, OpenView, Rules, TransactionEngine};

// ---------------------------------------------------------------------------
// Deterministic Heap Allocation Telemetry (`alloc_bytes` & `alloc_count`)
// ---------------------------------------------------------------------------

struct CountingAlloc;

static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);

// SAFETY: Forwards every allocation request unchanged to `std::alloc::System` while recording
// monotonically increasing byte and call counts via lock-free relaxed atomics.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Delegated directly to `std::alloc::System::alloc` with identical `layout`.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Delegated directly to `std::alloc::System::alloc_zeroed` with identical `layout`.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegated directly to `std::alloc::System::dealloc` with identical `ptr` & `layout`.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Delegated directly to `std::alloc::System::realloc` with identical arguments.
        let out = unsafe { System.realloc(ptr, layout, new_size) };
        if !out.is_null() && new_size > layout.size() {
            ALLOC_BYTES.fetch_add((new_size - layout.size()) as u64, Ordering::Relaxed);
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        out
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

#[inline]
fn alloc_snapshot() -> (u64, u64) {
    (
        ALLOC_BYTES.load(Ordering::Relaxed),
        ALLOC_COUNT.load(Ordering::Relaxed),
    )
}

// ---------------------------------------------------------------------------
// Build Provenance & Pinned Deterministic Parity Digests (Scale = 1)
// ---------------------------------------------------------------------------
const BUILD_GIT_SHA: &str = env!("PERF_FACTORY_BUILD_GIT_SHA");
const BUILD_GIT_DIRTY_STR: &str = env!("PERF_FACTORY_BUILD_GIT_DIRTY");

fn build_git_dirty() -> bool {
    BUILD_GIT_DIRTY_STR == "true"
}

// Any unintended consensus/wire/state mutation triggers `parity_ok = Some(false)` ->
// `CRITICAL_PARITY_DIVERGENCE`. Unpinned scales (`scale != 1`) report `parity_ok = None`.
const PINNED_MAINNET_DIGEST_SCALE_1: Option<&str> =
    Some("ee7cff56dfe554f4648c95777d0051bc5f88f66bb2a1323bfab002834c993ba5");
const PINNED_ALPHANET_DIGEST_SCALE_1: Option<&str> =
    Some("07f41b96e5804a08c106396154d490c2f5b12125fcbcaffd4d224d0886a27a2d");

// ---------------------------------------------------------------------------
// Mode Profiles & Adaptive Cutover Verification
// ---------------------------------------------------------------------------
// Mainnet overlay defaults are read directly from `xrpl_overlay::OverlayConfig::new(...)`
// AND pinned by explicit literal assertions matching production Mainnet defaults.
// Validator-private constants mirror `crates/xrpl-validator/src/node.rs:78-84,484,1166,1169`
// and `crates/xrpl-validator/src/ledger_store.rs:1066`.

const ADAPTIVE_CUTOVER_MIN_OPEN_RUNWAY_MS: u64 = 45;
const ADAPTIVE_CUTOVER_MAX_RTT_SAMPLE_MS: u64 = 1_000;

const EXPECTED_MAINNET_TXRR2_ENABLED: bool = true;
const EXPECTED_MAINNET_TX_BATCH_LINGER_MS: u64 = 5;
const EXPECTED_MAINNET_MAX_TX_ADMIT_PER_SEC: usize = 2_048;
const EXPECTED_MAINNET_WRITE_QUEUE_MAX_BYTES: usize = 16 * 1024 * 1024;
const MAINNET_TX_SET_NODE_CACHE_CAP: usize = 8_192;

const ALPHANET_TX_BATCH_LINGER_MS: u64 = 2;
const ALPHANET_MAX_TX_ADMIT_PER_SEC: usize = 16_384;
const ALPHANET_TX_SET_NODE_CACHE_CAP: usize = 32_768;
const ALPHANET_WRITE_QUEUE_MAX_BYTES: usize = 32 * 1024 * 1024;

/// RAII cleanup guard ensuring temporary Bonneville FlatState directories are always
/// removed even if a benchmark step panics.
struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn val_status_code(status: xrpl_consensus::ValStatus) -> u8 {
    match status {
        xrpl_consensus::ValStatus::Current => 1,
        xrpl_consensus::ValStatus::Stale => 2,
        xrpl_consensus::ValStatus::BadSeq => 3,
        xrpl_consensus::ValStatus::Multiple => 4,
        xrpl_consensus::ValStatus::Conflicting => 5,
    }
}

fn encode_tx_with_meta_leaf(raw_tx: &[u8], meta_bytes: &[u8]) -> Vec<u8> {
    let mut leaf = Vec::with_capacity(raw_tx.len() + meta_bytes.len() + 8);
    xrpl_codec::vl::encode_vl_len(raw_tx.len(), &mut leaf).unwrap();
    leaf.extend_from_slice(raw_tx);
    xrpl_codec::vl::encode_vl_len(meta_bytes.len(), &mut leaf).unwrap();
    leaf.extend_from_slice(meta_bytes);
    leaf
}

/// Pure deterministic mirror of Challenger's `compute_adaptive_tx_cutover_ms` invariant:
/// returns `0` when `configured_cutover_ms == 0` (Mainnet), and adapts to the 80% BFT
/// quorum peer RTT while preserving `>= 45ms` live open admission runway on Alphanet.
fn compute_adaptive_tx_cutover_ms(
    configured_cutover_ms: u64,
    open_floor_ms: u64,
    peer_rtts_ms: &[u64],
) -> u64 {
    if configured_cutover_ms == 0 {
        return 0;
    }
    let max_safe = open_floor_ms.saturating_sub(ADAPTIVE_CUTOVER_MIN_OPEN_RUNWAY_MS);
    let min_floor = configured_cutover_ms.min(max_safe);
    if peer_rtts_ms.is_empty() {
        return min_floor;
    }
    let mut sorted: Vec<u64> = peer_rtts_ms
        .iter()
        .map(|&rtt| rtt.min(ADAPTIVE_CUTOVER_MAX_RTT_SAMPLE_MS))
        .collect();
    sorted.sort_unstable();
    let n = sorted.len();
    let quorum_remote =
        ((n.saturating_add(1).saturating_mul(4).saturating_add(4)) / 5).saturating_sub(1);
    let idx = quorum_remote.saturating_sub(1).min(n - 1);
    let quorum_rtt_ms = sorted[idx];
    let target = (quorum_rtt_ms / 2).saturating_add(15);
    target.clamp(min_floor, max_safe)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ModeConfigSummary {
    preset: String,
    is_subsecond: bool,
    ledger_idle_interval_ms: u64,
    ledger_min_close_ms: u64,
    ledger_min_consensus_ms: u64,
    ledger_max_consensus_ms: u64,
    ledger_granularity_ms: u64,
    av_late_pct: usize,
    av_stuck_pct: usize,
    enforce_resolution_idle_floor: bool,
    use_monotonic_idle_timer: bool,
    allow_subsecond_validation_signing_time: bool,
    tx_cutover_before_close_ms: u64,
    effective_adaptive_cutover_ms: u64,
    txrr2_enabled: bool,
    tx_batch_linger_ms: u64,
    max_tx_admit_per_sec: usize,
    tx_set_node_cache_cap: usize,
    write_queue_max_bytes: usize,
}

fn mainnet_rippled_modern_parms() -> ConsensusParms {
    let parms = ConsensusParms::rippled_modern();
    assert!(
        !parms.is_subsecond(),
        "Mainnet rippled_modern must NOT be subsecond"
    );
    parms
        .validate()
        .expect("Mainnet rippled_modern parms must validate");
    parms
}

fn alphanet_350ms_parms() -> ConsensusParms {
    // Tighter sub-second 350ms Alphanet stress envelope (`min_consensus_ms = 175`,
    // `ledger_granularity_ms = 20`) exercising `node.rs` `is_subsecond()` path vs the
    // more conservative `180ms / 50ms` example in `docs/ALPHANET.md`.
    let parms = ConsensusParms {
        ledger_idle_interval_ms: 170,
        ledger_min_close_ms: 166,
        ledger_min_consensus_ms: 175,
        ledger_max_consensus_ms: 600,
        ledger_granularity_ms: 20,
        tx_cutover_before_close_ms: 95,
        use_monotonic_idle_timer: true,
        enforce_resolution_idle_floor: false,
        allow_subsecond_validation_signing_time: true,
        av_min_consensus_time_ms: 350,
        av_min_rounds: 1,
        ..ConsensusParms::rippled_modern()
    };
    assert!(
        parms.is_subsecond(),
        "Alphanet 350ms parms MUST be subsecond"
    );
    parms
        .validate()
        .expect("Alphanet 350ms parms must validate");
    parms
}

fn default_overlay_config() -> OverlayConfig {
    let (pk, sk) = Seed::from_passphrase("pf-overlay-defaults")
        .derive_node_keypair(KeyType::Ed25519)
        .unwrap();
    let cfg = OverlayConfig::new(pk, sk, std::net::SocketAddr::from(([127, 0, 0, 1], 51235)));
    assert_eq!(
        cfg.txrr2_enabled, EXPECTED_MAINNET_TXRR2_ENABLED,
        "Mainnet OverlayConfig::new txrr2_enabled drifted from expected literal"
    );
    assert_eq!(
        cfg.tx_batch_linger,
        Duration::from_millis(EXPECTED_MAINNET_TX_BATCH_LINGER_MS),
        "Mainnet OverlayConfig::new tx_batch_linger drifted from expected 5ms literal"
    );
    assert_eq!(
        cfg.max_tx_admit_per_sec as usize, EXPECTED_MAINNET_MAX_TX_ADMIT_PER_SEC,
        "Mainnet OverlayConfig::new max_tx_admit_per_sec drifted from expected 2048 literal"
    );
    assert_eq!(
        cfg.write_queue_max_bytes, EXPECTED_MAINNET_WRITE_QUEUE_MAX_BYTES,
        "Mainnet OverlayConfig::new write_queue_max_bytes drifted from expected 16 MiB literal"
    );
    cfg
}

fn summarize_mode_config(parms: &ConsensusParms, preset_name: &str) -> ModeConfigSummary {
    let is_sub = parms.is_subsecond();
    // Canonical 4-remote-peer WAN RTTs across EU/US-East/US-West/APAC (ms): [2, 88, 152, 186]
    let wan_rtts_ms = [2u64, 88, 152, 186];
    let open_floor = parms.ledger_idle_interval_ms.min(parms.ledger_min_close_ms);
    let effective_adaptive_cutover_ms =
        compute_adaptive_tx_cutover_ms(parms.tx_cutover_before_close_ms, open_floor, &wan_rtts_ms);

    let overlay_default = default_overlay_config();
    let (
        txrr2_enabled,
        tx_batch_linger_ms,
        max_tx_admit_per_sec,
        tx_set_node_cache_cap,
        write_queue_max_bytes,
    ) = if is_sub {
        (
            false,
            ALPHANET_TX_BATCH_LINGER_MS,
            ALPHANET_MAX_TX_ADMIT_PER_SEC,
            ALPHANET_TX_SET_NODE_CACHE_CAP,
            overlay_default
                .write_queue_max_bytes
                .max(ALPHANET_WRITE_QUEUE_MAX_BYTES),
        )
    } else {
        (
            overlay_default.txrr2_enabled,
            overlay_default.tx_batch_linger.as_millis() as u64,
            overlay_default.max_tx_admit_per_sec as usize,
            MAINNET_TX_SET_NODE_CACHE_CAP,
            overlay_default.write_queue_max_bytes,
        )
    };

    ModeConfigSummary {
        preset: preset_name.to_owned(),
        is_subsecond: is_sub,
        ledger_idle_interval_ms: parms.ledger_idle_interval_ms,
        ledger_min_close_ms: parms.ledger_min_close_ms,
        ledger_min_consensus_ms: parms.ledger_min_consensus_ms,
        ledger_max_consensus_ms: parms.ledger_max_consensus_ms,
        ledger_granularity_ms: parms.ledger_granularity_ms,
        av_late_pct: parms.av_late_pct,
        av_stuck_pct: parms.av_stuck_pct,
        enforce_resolution_idle_floor: parms.enforce_resolution_idle_floor,
        use_monotonic_idle_timer: parms.use_monotonic_idle_timer,
        allow_subsecond_validation_signing_time: parms.allow_subsecond_validation_signing_time,
        tx_cutover_before_close_ms: parms.tx_cutover_before_close_ms,
        effective_adaptive_cutover_ms,
        txrr2_enabled,
        tx_batch_linger_ms,
        max_tx_admit_per_sec,
        tx_set_node_cache_cap,
        write_queue_max_bytes,
    }
}

// ---------------------------------------------------------------------------
// JSON Telemetry Schema
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
struct PhaseMetrics {
    ops: usize,
    batches: usize,
    elapsed_ms: f64,
    ns_per_op: f64,
    ops_per_sec: f64,
    p50_us: f64,
    p99_us: f64,
    max_us: f64,
    alloc_bytes: u64,
    alloc_count: u64,
    digest: String,
}

#[derive(Debug, Clone, Serialize)]
struct ModeBenchmarkReport {
    mode_id: String,
    is_subsecond: bool,
    config_summary: ModeConfigSummary,
    total_ops: usize,
    tx_ops: usize,
    elapsed_ms: f64,
    ns_per_op: f64,
    ns_per_tx: f64,
    ops_per_sec: f64,
    tx_per_sec: f64,
    p50_us: f64,
    p99_us: f64,
    max_us: f64,
    alloc_bytes: u64,
    alloc_count: u64,
    alloc_bytes_per_tx: f64,
    alloc_count_per_tx: f64,
    state_digest: String,
    expected_state_digest: Option<String>,
    parity_ok: Option<bool>,
    phases: BTreeMap<String, PhaseMetrics>,
}

#[derive(Debug, Clone, Serialize)]
struct IsolationReport {
    checked: bool,
    zero_mode_leakage: bool,
    mainnet_digest_before_alphanet: String,
    mainnet_digest_after_alphanet: String,
    alphanet_digest: String,
    mainnet_config_untouched: bool,
    alphanet_subsecond_isolated: bool,
    codec_mantissa_scale_restored: bool,
    codec_worker_threads_restored: bool,
    checks: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct VersionProvenance {
    schema_version: u32,
    build_git_sha: String,
    build_git_dirty: bool,
}

#[derive(Debug, Clone, Serialize)]
struct FactoryBenchEnvelope {
    schema_version: u32,
    build_git_sha: String,
    build_git_dirty: bool,
    rayon_threads: usize,
    scale: usize,
    modes: BTreeMap<String, ModeBenchmarkReport>,
    isolation: Option<IsolationReport>,
}

// ---------------------------------------------------------------------------
// Statistical Helpers & Deterministic Fixtures
// ---------------------------------------------------------------------------

fn compute_percentiles(samples_us: &[f64]) -> (f64, f64, f64) {
    if samples_us.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    let mut sorted = samples_us.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();
    let p50 = sorted[n / 2];
    let p99_idx = ((n * 99) / 100).min(n - 1);
    let p99 = sorted[p99_idx];
    let max_v = sorted[n - 1];
    (round3(p50), round3(p99), round3(max_v))
}

#[inline]
fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn build_phase_metrics(
    ops: usize,
    batch_samples_us: &[f64],
    elapsed: Duration,
    alloc_bytes: u64,
    alloc_count: u64,
    digest_bytes: &[u8; 32],
) -> PhaseMetrics {
    let elapsed_s = elapsed.as_secs_f64();
    let elapsed_ms = round3(elapsed_s * 1_000.0);
    let ns_per_op = if ops > 0 {
        round3((elapsed_s * 1_000_000_000.0) / (ops as f64))
    } else {
        0.0
    };
    let ops_per_sec = if elapsed_s > 0.0 {
        round3((ops as f64) / elapsed_s)
    } else {
        0.0
    };
    let (p50_us, p99_us, max_us) = compute_percentiles(batch_samples_us);
    PhaseMetrics {
        ops,
        batches: batch_samples_us.len(),
        elapsed_ms,
        ns_per_op,
        ops_per_sec,
        p50_us,
        p99_us,
        max_us,
        alloc_bytes,
        alloc_count,
        digest: hex::encode(digest_bytes),
    }
}

fn make_account_root_sle(acct: AccountId, balance_drops: u64, seq: u32, flags: u32) -> STObject {
    let mut sle = STObject::new();
    sle.set_u16(sf::LEDGER_ENTRY_TYPE, 0x0061).unwrap();
    sle.set_u32(sf::FLAGS, flags).unwrap();
    sle.set_u32(sf::SEQUENCE, seq).unwrap();
    sle.set_u32(sf::OWNER_COUNT, 0).unwrap();
    sle.set_account(sf::ACCOUNT, acct).unwrap();
    sle.set_amount(sf::BALANCE, STAmount::xrp(balance_drops).unwrap())
        .unwrap();
    sle
}

fn build_signed_payment(
    sender_acct: AccountId,
    dest_acct: AccountId,
    seq: u32,
    amount_drops: u64,
    sk: &SecretKey,
    pk: &PublicKey,
) -> STObject {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
        .unwrap();
    tx.set_u32(sf::FLAGS, 0x8000_0000).unwrap();
    tx.set_u32(sf::SEQUENCE, seq).unwrap();
    tx.set_account(sf::ACCOUNT, sender_acct).unwrap();
    tx.set_account(sf::DESTINATION, dest_acct).unwrap();
    tx.set_amount(sf::AMOUNT, STAmount::xrp(amount_drops).unwrap())
        .unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
    sign_transaction(&mut tx, pk, sk).unwrap();
    tx
}

fn usd_currency() -> Currency {
    let mut b = [0u8; 20];
    b[12..15].copy_from_slice(b"USD");
    Currency(b)
}

#[derive(Clone)]
struct AccountActor {
    acct: AccountId,
    pk: PublicKey,
    sk: SecretKey,
}

fn derive_actor(label: &str, key_type: KeyType) -> AccountActor {
    let seed = Seed::from_passphrase(label);
    let sk = seed.derive_secret_key(key_type).unwrap();
    let pk = sk.derive_public_key(key_type).unwrap();
    let acct = AccountId::from_public_key(pk.as_bytes());
    AccountActor { acct, pk, sk }
}

fn current_codec_mantissa_scale() -> NumberMantissaScale {
    let prev = set_number_mantissa_scale(NumberMantissaScale::LargeLegacy);
    set_number_mantissa_scale(prev);
    prev
}

// ---------------------------------------------------------------------------
// Mode A: Traditional XRPL Mainnet (`rippled_modern`) Workload
// ---------------------------------------------------------------------------

struct MainnetFixtures {
    codec_txs: Vec<STObject>,
    codec_blobs: Vec<Vec<u8>>,
    shamap_keys: Vec<[u8; 32]>,
    shamap_vals: Vec<Vec<u8>>,
    base_state: SHAMap,
    header: LedgerHeader,
    payment_rounds: Vec<Vec<Vec<u8>>>,
    maker_offers: Vec<STObject>,
    taker_offers: Vec<STObject>,
    amm_swaps: Vec<STObject>,
    unl_keys: Vec<(NodePublicKey, NodePrivateKey)>,
}

fn build_mainnet_fixtures(scale: usize) -> MainnetFixtures {
    let n_accts = 32usize;
    let senders: Vec<AccountActor> = (0..n_accts)
        .map(|i| derive_actor(&format!("pf-mn-sender-{i}"), KeyType::Ed25519))
        .collect();
    let dests: Vec<AccountActor> = (0..n_accts)
        .map(|i| derive_actor(&format!("pf-mn-dest-{i}"), KeyType::Ed25519))
        .collect();

    let issuer = derive_actor("pf-mn-issuer", KeyType::Secp256k1);
    let maker = derive_actor("pf-mn-maker", KeyType::Ed25519);
    let taker = derive_actor("pf-mn-taker", KeyType::Ed25519);
    let lp = derive_actor("pf-mn-amm-lp", KeyType::Ed25519);
    let trader = derive_actor("pf-mn-amm-trader", KeyType::Ed25519);
    let usd = usd_currency();

    let mut header = LedgerHeader::default();
    header.ledger_seq = 109_200_000;
    header.close_time = 852_000_000;
    header.close_time_resolution = 10;
    header.drops = 99_985_000_000_000_000;

    let mut raw_state = SHAMap::new(SHAMapKind::State);
    for a in senders.iter().chain(dests.iter()) {
        raw_state
            .insert(
                Keylet::account(&a.acct).key.0,
                serialize(&make_account_root_sle(a.acct, 500_000_000_000, 1, 0)).unwrap(),
            )
            .unwrap();
    }
    // lsfDefaultRipple (0x0080_0000) on issuer for CLOB + XLS-30 AMM
    raw_state
        .insert(
            Keylet::account(&issuer.acct).key.0,
            serialize(&make_account_root_sle(
                issuer.acct,
                5_000_000_000_000,
                1,
                0x0080_0000,
            ))
            .unwrap(),
        )
        .unwrap();
    for a in [&maker, &taker, &lp, &trader] {
        raw_state
            .insert(
                Keylet::account(&a.acct).key.0,
                serialize(&make_account_root_sle(a.acct, 5_000_000_000_000, 1, 0)).unwrap(),
            )
            .unwrap();
    }
    raw_state.set_immutable();

    // Bootstrap trustlines, USD funding, and XLS-30 XRP/USD AMM pool into `base_state`
    let engine = TransactionEngine::new();
    let rules = Rules::mainnet_defaults();
    let fees = FeeSettings::default();
    let mut setup_view = OpenView::new_open(&header, &raw_state, rules, fees);

    for actor in [&maker, &taker, &lp, &trader] {
        let mut ts = STObject::new();
        ts.set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet as u16)
            .unwrap();
        ts.set_u32(sf::SEQUENCE, 1).unwrap();
        ts.set_account(sf::ACCOUNT, actor.acct).unwrap();
        ts.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        ts.set_amount(
            sf::LIMIT_AMOUNT,
            STAmount::iou_from_u64(10_000_000, 0, false, usd, issuer.acct).unwrap(),
        )
        .unwrap();
        sign_transaction(&mut ts, &actor.pk, &actor.sk).unwrap();
        let res = engine
            .apply(&mut setup_view, &ts, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert!(res.ter.is_tes_success());
    }

    for (idx, recipient) in [(&maker, 500_000u64), (&lp, 500_000u64)]
        .into_iter()
        .enumerate()
    {
        let mut pay = STObject::new();
        pay.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        pay.set_u32(sf::SEQUENCE, (idx as u32) + 1).unwrap();
        pay.set_account(sf::ACCOUNT, issuer.acct).unwrap();
        pay.set_account(sf::DESTINATION, recipient.0.acct).unwrap();
        pay.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        pay.set_amount(
            sf::AMOUNT,
            STAmount::iou_from_u64(recipient.1, 0, false, usd, issuer.acct).unwrap(),
        )
        .unwrap();
        sign_transaction(&mut pay, &issuer.pk, &issuer.sk).unwrap();
        let res = engine
            .apply(&mut setup_view, &pay, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert!(res.ter.is_tes_success());
    }

    let mut create_amm = STObject::new();
    create_amm
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::AMMCreate as u16)
        .unwrap();
    create_amm.set_u32(sf::SEQUENCE, 2).unwrap();
    create_amm.set_account(sf::ACCOUNT, lp.acct).unwrap();
    create_amm
        .set_amount(sf::FEE, STAmount::xrp(2_000_000).unwrap())
        .unwrap();
    create_amm
        .set_amount(sf::AMOUNT, STAmount::xrp(100_000_000_000).unwrap())
        .unwrap();
    create_amm
        .set_amount(
            sf::AMOUNT2,
            STAmount::iou_from_u64(50_000, 0, false, usd, issuer.acct).unwrap(),
        )
        .unwrap();
    create_amm.set_u16(sf::TRADING_FEE, 300).unwrap();
    sign_transaction(&mut create_amm, &lp.pk, &lp.sk).unwrap();
    let res = engine
        .apply(&mut setup_view, &create_amm, ApplyFlags::PREVERIFIED_SIG)
        .unwrap();
    assert!(res.ter.is_tes_success(), "AMMCreate failed: {:?}", res.ter);

    let mut base_state = setup_view.state_map().snapshot();
    base_state.set_immutable();

    // Build deterministic multi-round Payment batches (8 rounds * scale * 32 txs)
    let n_rounds = 8 * scale;
    let mut payment_rounds = Vec::with_capacity(n_rounds);
    let mut codec_txs = Vec::with_capacity(32);
    let mut codec_blobs = Vec::with_capacity(32);

    for r in 0..n_rounds {
        let seq = (r as u32) + 1;
        let mut batch = Vec::with_capacity(n_accts);
        for i in 0..n_accts {
            let tx = build_signed_payment(
                senders[i].acct,
                dests[(i + r) % n_accts].acct,
                seq,
                250_000 + ((i as u64) * 100),
                &senders[i].sk,
                &senders[i].pk,
            );
            let blob = serialize(&tx).unwrap();
            if r == 0 {
                codec_txs.push(tx);
                codec_blobs.push(blob.clone());
            }
            batch.push(blob);
        }
        payment_rounds.push(batch);
    }

    // Build 40 * scale CLOB OfferCreate pairs (80 * scale txs)
    let n_dex_pairs = 40 * scale;
    let mut maker_offers = Vec::with_capacity(n_dex_pairs);
    let mut taker_offers = Vec::with_capacity(n_dex_pairs);
    for i in 0..n_dex_pairs {
        let seq = (i as u32) + 2;
        let mut mo = STObject::new();
        mo.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
            .unwrap();
        mo.set_u32(sf::SEQUENCE, seq).unwrap();
        mo.set_account(sf::ACCOUNT, maker.acct).unwrap();
        mo.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        mo.set_amount(sf::TAKER_PAYS, STAmount::xrp(5_000_000).unwrap())
            .unwrap();
        mo.set_amount(
            sf::TAKER_GETS,
            STAmount::iou_from_u64(2, 0, false, usd, issuer.acct).unwrap(),
        )
        .unwrap();
        sign_transaction(&mut mo, &maker.pk, &maker.sk).unwrap();
        maker_offers.push(mo);

        let mut to = STObject::new();
        to.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
            .unwrap();
        to.set_u32(sf::SEQUENCE, seq).unwrap();
        to.set_account(sf::ACCOUNT, taker.acct).unwrap();
        to.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        to.set_amount(
            sf::TAKER_PAYS,
            STAmount::iou_from_u64(2, 0, false, usd, issuer.acct).unwrap(),
        )
        .unwrap();
        to.set_amount(sf::TAKER_GETS, STAmount::xrp(5_000_000).unwrap())
            .unwrap();
        sign_transaction(&mut to, &taker.pk, &taker.sk).unwrap();
        taker_offers.push(to);
    }

    // Build 40 * scale XLS-30 AMM cross-currency Payment swaps
    let n_amm_swaps = 40 * scale;
    let mut amm_swaps = Vec::with_capacity(n_amm_swaps);
    for i in 0..n_amm_swaps {
        let mut sw = STObject::new();
        sw.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        sw.set_u32(sf::SEQUENCE, (i as u32) + 2).unwrap();
        sw.set_account(sf::ACCOUNT, trader.acct).unwrap();
        sw.set_account(sf::DESTINATION, trader.acct).unwrap();
        sw.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        sw.set_amount(
            sf::AMOUNT,
            STAmount::iou_from_u64(5, 0, false, usd, issuer.acct).unwrap(),
        )
        .unwrap();
        sw.set_amount(sf::SEND_MAX, STAmount::xrp(25_000_000).unwrap())
            .unwrap();
        sign_transaction(&mut sw, &trader.pk, &trader.sk).unwrap();
        amm_swaps.push(sw);
    }

    // SHAMap deterministic leaf corpus (2,048 leaves)
    let n_leaves = 2_048usize;
    let mut shamap_keys = Vec::with_capacity(n_leaves);
    let mut shamap_vals = Vec::with_capacity(n_leaves);
    for i in 0..n_leaves {
        let k = sha512_half(&[b"pf-mn-leaf".as_slice(), &(i as u64).to_le_bytes()].concat());
        let mut v = vec![0x3Cu8; 160];
        v[..8].copy_from_slice(&(i as u64).to_le_bytes());
        shamap_keys.push(k);
        shamap_vals.push(v);
    }

    let unl_keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..5usize)
        .map(|i| {
            Seed::from_passphrase(&format!("pf-mn-unl-{i}"))
                .derive_node_keypair(KeyType::Ed25519)
                .unwrap()
        })
        .collect();

    MainnetFixtures {
        codec_txs,
        codec_blobs,
        shamap_keys,
        shamap_vals,
        base_state,
        header,
        payment_rounds,
        maker_offers,
        taker_offers,
        amm_swaps,
        unl_keys,
    }
}

fn run_mainnet_workload(
    fix: &MainnetFixtures,
    scale: usize,
    inject_regression_us: u64,
    inject_parity_flip: bool,
) -> ModeBenchmarkReport {
    let parms = mainnet_rippled_modern_parms();
    let cfg_summary = summarize_mode_config(&parms, "ConsensusParms::rippled_modern");
    assert!(!cfg_summary.is_subsecond);
    assert!(cfg_summary.txrr2_enabled);
    assert_eq!(cfg_summary.effective_adaptive_cutover_ms, 0);

    let mut phases = BTreeMap::new();
    let mut all_batch_samples_us = Vec::new();
    let (alloc_b0, alloc_c0) = alloc_snapshot();
    let t_mode_start = Instant::now();

    // -----------------------------------------------------------------------
    // Phase 1: Canonical Binary Codec Round-Trips + STAmount IOU Math
    // -----------------------------------------------------------------------
    let (p1_b0, p1_c0) = alloc_snapshot();
    let t_p1 = Instant::now();
    let codec_batches = 40 * scale;
    let mut p1_samples = Vec::with_capacity(codec_batches);
    let mut codec_acc = [0u8; 32];
    let usd = usd_currency();
    let iss = AccountId([0x11u8; 20]);
    let amt_a = STAmount::iou_from_u64(123_456_789, -4, false, usd, iss).unwrap();
    let amt_b = STAmount::iou_from_u64(987_654_321, -5, false, usd, iss).unwrap();

    for b in 0..codec_batches {
        let tb = Instant::now();
        let mut batch_hash_input = Vec::with_capacity(128);
        for idx in 0..fix.codec_txs.len() {
            let ser_bytes = serialize(black_box(&fix.codec_txs[idx])).unwrap();
            assert_eq!(ser_bytes, fix.codec_blobs[idx]);
            let decoded = deserialize(black_box(&ser_bytes)).unwrap();
            let sign_bytes = serialize_for_signing(black_box(&decoded)).unwrap();
            let sum = amt_a.add(&amt_b).unwrap();
            let prod = sum.mul(&amt_b, None).unwrap();
            let quot = prod.div(&amt_b, None).unwrap();
            black_box(quot);
            if b == 0 && idx < 4 {
                batch_hash_input.extend_from_slice(&sha512_half(&sign_bytes));
            }
        }
        if inject_regression_us > 0 {
            std::thread::sleep(Duration::from_micros(inject_regression_us));
        }
        if b == 0 {
            codec_acc = sha512_half(&batch_hash_input);
        }
        let dt_us = tb.elapsed().as_secs_f64() * 1_000_000.0;
        p1_samples.push(dt_us);
        all_batch_samples_us.push(dt_us);
    }
    let p1_elapsed = t_p1.elapsed();
    let (p1_b1, p1_c1) = alloc_snapshot();
    // Each tx in each batch performs 3 codec ops (serialize + deserialize + serialize_for_signing) + IOU math
    let p1_ops = codec_batches * fix.codec_txs.len() * 3;
    phases.insert(
        "codec_roundtrip".to_owned(),
        build_phase_metrics(
            p1_ops,
            &p1_samples,
            p1_elapsed,
            p1_b1 - p1_b0,
            p1_c1 - p1_c0,
            &codec_acc,
        ),
    );

    // -----------------------------------------------------------------------
    // Phase 2: SHAMap State Tree Insertions + COW (`snapshot`) + Merkle Proofs
    // -----------------------------------------------------------------------
    let (p2_b0, p2_c0) = alloc_snapshot();
    let t_p2 = Instant::now();
    let mut shamap = SHAMap::new(SHAMapKind::State);
    for i in 0..fix.shamap_keys.len() {
        shamap
            .insert(fix.shamap_keys[i], fix.shamap_vals[i].clone())
            .unwrap();
    }
    shamap.set_immutable();
    let initial_shamap_root = shamap.root_hash();

    let cow_rounds = 24 * scale;
    let mutations_per_round = 48usize;
    let mut p2_samples = Vec::with_capacity(cow_rounds);
    let mut current_map = shamap.clone();
    let mut last_cow_root = initial_shamap_root;

    for r in 0..cow_rounds {
        let tb = Instant::now();
        let mut fork = current_map.snapshot();
        for j in 0..mutations_per_round {
            let idx = (r * mutations_per_round + j) % fix.shamap_keys.len();
            let mut v = fix.shamap_vals[idx].clone();
            v[8..16].copy_from_slice(&(r as u64).to_le_bytes());
            fork.update(fix.shamap_keys[idx], v).unwrap();
        }
        last_cow_root = fork.root_hash();
        // Verify Merkle inclusion proof on one mutated leaf per COW round
        let probe_idx = (r * mutations_per_round) % fix.shamap_keys.len();
        let proof = fork.get_proof_path(&fix.shamap_keys[probe_idx]).unwrap();
        let extracted =
            verify_proof_extract(&last_cow_root, &fix.shamap_keys[probe_idx], &proof).unwrap();
        assert_eq!(&extracted[8..16], &(r as u64).to_le_bytes());
        fork.set_immutable();
        current_map = fork;
        let dt_us = tb.elapsed().as_secs_f64() * 1_000_000.0;
        p2_samples.push(dt_us);
        all_batch_samples_us.push(dt_us);
    }
    // Immutable parent SHAMap root MUST remain completely unchanged after 24 COW forks
    assert_eq!(shamap.root_hash(), initial_shamap_root);
    let p2_elapsed = t_p2.elapsed();
    let (p2_b1, p2_c1) = alloc_snapshot();
    let p2_ops = fix.shamap_keys.len() + cow_rounds * (mutations_per_round + 1);
    phases.insert(
        "shamap_cow_merkle".to_owned(),
        build_phase_metrics(
            p2_ops,
            &p2_samples,
            p2_elapsed,
            p2_b1 - p2_b0,
            p2_c1 - p2_c0,
            &last_cow_root,
        ),
    );

    // -----------------------------------------------------------------------
    // Phase 3: Tx-Engine Execution Batch (Payments + CLOB DEX + XLS-30 AMM)
    // -----------------------------------------------------------------------
    let (p3_b0, p3_c0) = alloc_snapshot();
    let t_p3 = Instant::now();
    let engine = TransactionEngine::new();
    let rules = Rules::mainnet_defaults();
    let fees = FeeSettings::default();
    let mut running_state = fix.base_state.clone();
    let mut running_header = fix.header.clone();
    let mut p3_samples = Vec::with_capacity(fix.payment_rounds.len() + 2);
    let mut tx_ops = 0usize;

    // 3a. Multi-ledger canonical TxSet + Payment execution rounds
    for (r_idx, raw_batch) in fix.payment_rounds.iter().enumerate() {
        let tb = Instant::now();
        let mut tx_set = TxSet::new();
        for raw in raw_batch {
            tx_set.insert_raw(raw.clone()).unwrap();
        }
        let ordered = canonical_tx_order(&tx_set).unwrap();

        let mut next_hdr = running_header.clone();
        next_hdr.ledger_seq += 1;
        next_hdr.parent_hash = running_header.hash;
        next_hdr.parent_close_time = running_header.close_time;
        next_hdr.close_time += 4;

        let mut view = OpenView::new_closing(&next_hdr, &running_state, rules.clone(), fees);
        let mut tx_tree = SHAMap::new(SHAMapKind::TransactionWithMeta);
        for item in &ordered {
            let tx = deserialize(&item.raw_tx).unwrap();
            assert!(verify_transaction_signature(&tx).unwrap());
            let res = engine
                .apply_precomputed(
                    &mut view,
                    &tx,
                    item.tx_id,
                    Some(&item.raw_tx),
                    ApplyFlags::PREVERIFIED_SIG,
                )
                .unwrap();
            assert!(
                res.ter.is_tes_success(),
                "Mainnet Payment failed: {:?}",
                res.ter
            );
            let meta_bytes = res
                .meta
                .as_ref()
                .and_then(|m| m.to_bytes().ok())
                .expect("closing ledger Mainnet Payment must emit TxMeta");
            tx_tree
                .insert(
                    item.tx_id.0,
                    encode_tx_with_meta_leaf(&item.raw_tx, &meta_bytes),
                )
                .unwrap();
            tx_ops += 1;
        }
        next_hdr.account_hash = view.state_map().root_hash();
        next_hdr.tx_hash = tx_tree.root_hash();
        next_hdr.update_hash();
        let mut committed = view.state_map().snapshot();
        committed.set_immutable();
        running_state = committed;
        running_header = next_hdr;
        let _ = r_idx;

        let dt_us = tb.elapsed().as_secs_f64() * 1_000_000.0;
        p3_samples.push(dt_us);
        all_batch_samples_us.push(dt_us);
    }

    // 3b. CLOB DEX OfferCreate placement & full crossing + XLS-30 AMM swaps ledger
    {
        let mut next_hdr = running_header.clone();
        next_hdr.ledger_seq += 1;
        next_hdr.parent_hash = running_header.hash;
        next_hdr.parent_close_time = running_header.close_time;
        next_hdr.close_time += 4;
        let mut view = OpenView::new_closing(&next_hdr, &running_state, rules, fees);
        let mut tx_tree = SHAMap::new(SHAMapKind::TransactionWithMeta);

        let tb_dex = Instant::now();
        for i in 0..fix.maker_offers.len() {
            for offer in [&fix.maker_offers[i], &fix.taker_offers[i]] {
                let res = engine
                    .apply(&mut view, offer, ApplyFlags::PREVERIFIED_SIG)
                    .unwrap();
                assert!(
                    res.ter.is_tes_success(),
                    "DEX OfferCreate failed: {:?}",
                    res.ter
                );
                let raw = serialize(offer).unwrap();
                let meta_bytes = res
                    .meta
                    .as_ref()
                    .and_then(|m| m.to_bytes().ok())
                    .expect("DEX OfferCreate must emit TxMeta");
                let tx_id = xrpl_codec::transaction_id(offer).unwrap();
                tx_tree
                    .insert(tx_id.0, encode_tx_with_meta_leaf(&raw, &meta_bytes))
                    .unwrap();
                tx_ops += 1;
            }
        }
        let dt_dex_us = tb_dex.elapsed().as_secs_f64() * 1_000_000.0;
        p3_samples.push(dt_dex_us);
        all_batch_samples_us.push(dt_dex_us);

        let tb_amm = Instant::now();
        for sw in &fix.amm_swaps {
            let res = engine
                .apply(&mut view, sw, ApplyFlags::PREVERIFIED_SIG)
                .unwrap();
            assert!(res.ter.is_tes_success(), "AMM swap failed: {:?}", res.ter);
            let raw = serialize(sw).unwrap();
            let meta_bytes = res
                .meta
                .as_ref()
                .and_then(|m| m.to_bytes().ok())
                .expect("AMM swap must emit TxMeta");
            let tx_id = xrpl_codec::transaction_id(sw).unwrap();
            tx_tree
                .insert(tx_id.0, encode_tx_with_meta_leaf(&raw, &meta_bytes))
                .unwrap();
            tx_ops += 1;
        }
        let dt_amm_us = tb_amm.elapsed().as_secs_f64() * 1_000_000.0;
        p3_samples.push(dt_amm_us);
        all_batch_samples_us.push(dt_amm_us);

        next_hdr.account_hash = view.state_map().root_hash();
        next_hdr.tx_hash = tx_tree.root_hash();
        next_hdr.update_hash();
        let mut committed = view.state_map().snapshot();
        committed.set_immutable();
        running_state = committed;
        running_header = next_hdr;
    }
    let p3_elapsed = t_p3.elapsed();
    let (p3_b1, p3_c1) = alloc_snapshot();
    let p3_digest = sha512_half(
        &[
            running_header.hash.as_slice(),
            running_header.account_hash.as_slice(),
            running_header.tx_hash.as_slice(),
            running_state.root_hash().as_slice(),
        ]
        .concat(),
    );
    phases.insert(
        "tx_engine_payment_dex_amm".to_owned(),
        build_phase_metrics(
            tx_ops,
            &p3_samples,
            p3_elapsed,
            p3_b1 - p3_b0,
            p3_c1 - p3_c0,
            &p3_digest,
        ),
    );

    // -----------------------------------------------------------------------
    // Phase 4: Mainnet RCPA Consensus Rounds (`ConsensusParms::rippled_modern`)
    // -----------------------------------------------------------------------
    let (p4_b0, p4_c0) = alloc_snapshot();
    let t_p4 = Instant::now();
    let unl_pks: Vec<NodePublicKey> = fix.unl_keys.iter().map(|(pk, _)| *pk).collect();
    let mut start_hdr = running_header.clone();
    start_hdr.validated = true;
    let mut now_s = start_hdr.close_time;
    let mut mono_ms = 0u64;

    let mut c_engine = ConsensusEngine::new(
        ConsensusConfig {
            validator_keys: Some(fix.unl_keys[0].clone()),
            parms: parms.clone(),
            trusted_unl: unl_pks.clone(),
            proposing: true,
            require_trusted_proposals: true,
            validation_cookie: 101,
            quorum_override: None,
        },
        start_hdr.clone(),
        now_s,
        mono_ms,
    );
    assert!(!c_engine.parms().is_subsecond());
    assert_eq!(c_engine.validation_tracker().quorum(), 4);

    let consensus_rounds = 12 * scale;
    let mut p4_samples = Vec::with_capacity(consensus_rounds);
    let mut prev_hdr = start_hdr;
    let empty_tx_set_id = TxSet::new().id();
    let peer_ids: Vec<[u8; 20]> = unl_pks
        .iter()
        .map(|pk| AccountId::from_public_key(pk.as_bytes()).0)
        .collect();
    let mut val_acc = [0u8; 32];

    for r in 0..consensus_rounds {
        let tb = Instant::now();
        // Standard 4-second Mainnet ledger cadence
        mono_ms += 2_000;
        now_s += 2;
        let _ = c_engine.timer_entry(now_s, mono_ms);

        for peer_idx in 1..fix.unl_keys.len() {
            let (pk, sk) = &fix.unl_keys[peer_idx];
            let prop = Proposal::new_initial(
                pk.node_id(),
                prev_hdr.hash256(),
                empty_tx_set_id,
                now_s,
                now_s,
            );
            let signed_prop = PeerProposal::sign_new(prop, pk, sk).unwrap();
            let _ = c_engine.peer_proposal(now_s, signed_prop).unwrap();
        }

        // Avalanche dispute voting using `rippled_modern` cutoffs (70% late, 95% stuck)
        let mut disputes: Vec<DisputedTx> = (0..16usize)
            .map(|d| {
                let id = Hash256(sha512_half(&((r * 16 + d) as u64).to_le_bytes()));
                DisputedTx::new(id, vec![0xAB; 64], d % 2 == 0)
            })
            .collect();
        for (p_idx, peer) in peer_ids.iter().enumerate() {
            for d in &mut disputes {
                d.set_vote(*peer, (p_idx + r) % 4 != 0);
            }
        }
        let mut dispute_bits = Vec::with_capacity(disputes.len() * 3);
        for d in &mut disputes {
            let changed = black_box(d.update_vote(90, true, &parms));
            dispute_bits.push(((d.our_vote() as u8) << 1) | (changed as u8));
            dispute_bits.push(d.yays() as u8);
            dispute_bits.push(d.nays() as u8);
        }

        mono_ms += 2_000;
        now_s += 2;
        let sim_actions = c_engine.simulate(now_s, mono_ms, Some(100));

        let mut closed = prev_hdr.clone();
        closed.ledger_seq += 1;
        closed.parent_hash = prev_hdr.hash;
        closed.parent_close_time = prev_hdr.close_time;
        closed.close_time = now_s;
        closed.update_hash();

        let actions = c_engine
            .on_ledger_closed(now_s, mono_ms, closed.clone())
            .unwrap();

        // Feed remote 4/5 UNL SignedValidations so quorum advances cleanly every round
        let val_payload = ValidationPayload {
            ledger_seq: closed.ledger_seq,
            ledger_hash: closed.hash256(),
            signing_time: now_s,
            is_full: true,
            consensus_hash: Some(empty_tx_set_id),
            close_time: Some(now_s),
            cookie: Some(101),
            validated_hash: None,
            load_fee: None,
            server_version: None,
            base_fee_drops: Some(10),
            reserve_base_drops: None,
            reserve_increment_drops: None,
            amendments: None,
        };
        let mut peer_val_statuses = Vec::with_capacity(fix.unl_keys.len());
        for peer_idx in 1..fix.unl_keys.len() {
            let (pk, sk) = &fix.unl_keys[peer_idx];
            let sv = SignedValidation::build_and_sign(&val_payload, pk, sk).unwrap();
            assert!(sv.verify().unwrap());
            c_engine
                .validation_tracker_mut()
                .register_ledger_header(closed.clone());
            let st = c_engine.validation_tracker_mut().add(now_s, sv);
            peer_val_statuses.push(val_status_code(st));
        }
        let own_val_hash = actions
            .iter()
            .find_map(|a| match a {
                ConsensusAction::BroadcastValidation(v) if v.ledger_seq == closed.ledger_seq => {
                    Some(v.ledger_hash.0)
                }
                _ => None,
            })
            .expect("Mainnet round must emit BroadcastValidation");
        let sim_close_count = sim_actions
            .iter()
            .filter(|a| matches!(a, ConsensusAction::CloseLedger(_)))
            .count() as u8;

        val_acc = sha512_half(
            &[
                val_acc.as_slice(),
                closed.hash.as_slice(),
                own_val_hash.as_slice(),
                &[sim_close_count],
                &dispute_bits,
                &peer_val_statuses,
            ]
            .concat(),
        );
        let _ = c_engine.start_round(now_s, mono_ms, closed.hash256(), closed.clone(), &[], true);
        prev_hdr = closed;

        let dt_us = tb.elapsed().as_secs_f64() * 1_000_000.0;
        p4_samples.push(dt_us);
        all_batch_samples_us.push(dt_us);
    }
    let p4_elapsed = t_p4.elapsed();
    let (p4_b1, p4_c1) = alloc_snapshot();
    // 4 peer proposals + 4 peer validations + 16 dispute updates per round
    let p4_ops = consensus_rounds * 24;
    phases.insert(
        "consensus_rcpa_rippled_modern".to_owned(),
        build_phase_metrics(
            p4_ops,
            &p4_samples,
            p4_elapsed,
            p4_b1 - p4_b0,
            p4_c1 - p4_c0,
            &val_acc,
        ),
    );

    let mode_elapsed = t_mode_start.elapsed();
    let (alloc_b1, alloc_c1) = alloc_snapshot();
    let total_alloc_bytes = alloc_b1 - alloc_b0;
    let total_alloc_count = alloc_c1 - alloc_c0;
    let total_ops = p1_ops + p2_ops + tx_ops + p4_ops;

    let mut digest_material = Vec::with_capacity(128);
    digest_material.extend_from_slice(&codec_acc);
    digest_material.extend_from_slice(&last_cow_root);
    digest_material.extend_from_slice(&p3_digest);
    digest_material.extend_from_slice(&val_acc);
    if inject_parity_flip {
        digest_material[0] ^= 0x01;
    }
    let state_digest = hex::encode(sha512_half(&digest_material));
    let expected = if scale == 1 {
        PINNED_MAINNET_DIGEST_SCALE_1.map(str::to_owned)
    } else {
        None
    };
    let parity_ok = expected.as_ref().map(|exp| exp == &state_digest);

    let elapsed_s = mode_elapsed.as_secs_f64();
    let (p50_us, p99_us, max_us) = compute_percentiles(&all_batch_samples_us);

    ModeBenchmarkReport {
        mode_id: "mainnet_rippled_modern".to_owned(),
        is_subsecond: false,
        config_summary: cfg_summary,
        total_ops,
        tx_ops,
        elapsed_ms: round3(elapsed_s * 1_000.0),
        ns_per_op: round3((elapsed_s * 1_000_000_000.0) / (total_ops as f64)),
        ns_per_tx: round3((elapsed_s * 1_000_000_000.0) / (tx_ops as f64)),
        ops_per_sec: round3((total_ops as f64) / elapsed_s),
        tx_per_sec: round3((tx_ops as f64) / elapsed_s),
        p50_us,
        p99_us,
        max_us,
        alloc_bytes: total_alloc_bytes,
        alloc_count: total_alloc_count,
        alloc_bytes_per_tx: round3((total_alloc_bytes as f64) / (tx_ops as f64)),
        alloc_count_per_tx: round3((total_alloc_count as f64) / (tx_ops as f64)),
        state_digest,
        expected_state_digest: expected,
        parity_ok,
        phases,
    }
}

// ---------------------------------------------------------------------------
// Mode B: Sub-Second High-TPS Alphanet (`350ms` Consensus Mode) Workload
// ---------------------------------------------------------------------------

struct AlphanetFixtures {
    base_state: SHAMap,
    base_entries: Vec<([u8; 32], Option<Vec<u8>>)>,
    header: LedgerHeader,
    // Micro-batches arriving across 350ms rounds (each tx tagged with arrival offset ms in open window)
    rounds_txs: Vec<Vec<(u64, STObject, Vec<u8>)>>,
    unl_keys: Vec<(NodePublicKey, NodePrivateKey)>,
}

fn build_alphanet_fixtures(scale: usize) -> AlphanetFixtures {
    let n_accts = 64usize;
    let senders: Vec<AccountActor> = (0..n_accts)
        .map(|i| derive_actor(&format!("pf-alpha-sender-{i}"), KeyType::Ed25519))
        .collect();
    let dests: Vec<AccountActor> = (0..n_accts)
        .map(|i| derive_actor(&format!("pf-alpha-dest-{i}"), KeyType::Ed25519))
        .collect();

    let mut header = LedgerHeader::default();
    header.ledger_seq = 1_000_000;
    header.close_time = 852_100_000;
    header.close_time_resolution = 10;
    header.drops = 100_000_000_000_000_000;

    let mut base_state = SHAMap::new(SHAMapKind::State);
    let mut base_entries = Vec::with_capacity(n_accts * 2);
    for a in senders.iter().chain(dests.iter()) {
        let key = Keylet::account(&a.acct).key.0;
        let bytes = serialize(&make_account_root_sle(a.acct, 500_000_000_000, 1, 0)).unwrap();
        base_state.insert(key, bytes.clone()).unwrap();
        base_entries.push((key, Some(bytes)));
    }
    base_state.set_immutable();

    // 12 sub-second ledger bursts * scale, 64 txs per burst (768 * scale txs),
    // with deterministic arrival timestamps spanning 0..160ms across 2ms micro-batches!
    let n_bursts = 12 * scale;
    let mut rounds_txs = Vec::with_capacity(n_bursts);
    for r in 0..n_bursts {
        let seq = (r as u32) + 1;
        let mut burst = Vec::with_capacity(n_accts);
        for i in 0..n_accts {
            // 2ms micro-batch arrival timestamp in [0, 158]ms within the 166ms open window
            let arrival_offset_ms = ((i as u64) / 4) * 10;
            let tx = build_signed_payment(
                senders[i].acct,
                dests[(i + r + 1) % n_accts].acct,
                seq,
                100_000 + ((i as u64) * 50),
                &senders[i].sk,
                &senders[i].pk,
            );
            let raw = serialize(&tx).unwrap();
            burst.push((arrival_offset_ms, tx, raw));
        }
        rounds_txs.push(burst);
    }

    let unl_keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..5usize)
        .map(|i| {
            Seed::from_passphrase(&format!("pf-alpha-unl-{i}"))
                .derive_node_keypair(KeyType::Ed25519)
                .unwrap()
        })
        .collect();

    AlphanetFixtures {
        base_state,
        base_entries,
        header,
        rounds_txs,
        unl_keys,
    }
}

fn run_alphanet_workload(
    fix: &AlphanetFixtures,
    scale: usize,
    inject_regression_us: u64,
    inject_parity_flip: bool,
) -> ModeBenchmarkReport {
    let parms = alphanet_350ms_parms();
    let cfg_summary = summarize_mode_config(&parms, "Alphanet 350ms ([consensus])");
    assert!(cfg_summary.is_subsecond);
    assert!(
        !cfg_summary.txrr2_enabled,
        "Alphanet 350ms must disable txrr2 pull gossip"
    );
    assert_eq!(
        cfg_summary.tx_batch_linger_ms, 2,
        "Alphanet 350ms uses 2ms micro-batching"
    );
    // Open floor = min(170, 166) = 166ms; max_safe = 166 - 45 = 121ms;
    // WAN RTTs [2, 88, 152, 186] -> 80% quorum across 5 validators is 3rd remote peer = 152ms -> 152/2 + 15 = 91 -> clamped to min_floor=95ms!
    assert_eq!(cfg_summary.effective_adaptive_cutover_ms, 95);

    let mut phases = BTreeMap::new();
    let mut all_batch_samples_us = Vec::new();
    let (alloc_b0, alloc_c0) = alloc_snapshot();
    let t_mode_start = Instant::now();

    // -----------------------------------------------------------------------
    // Phase 1: 2ms Micro-Batched Parallel Preverify + Adaptive Cutover + TxSet
    // -----------------------------------------------------------------------
    let (p1_b0, p1_c0) = alloc_snapshot();
    let t_p1 = Instant::now();
    let open_floor_ms = parms.ledger_idle_interval_ms.min(parms.ledger_min_close_ms);
    let cutover_start_ms = open_floor_ms - cfg_summary.effective_adaptive_cutover_ms; // 166 - 95 = 71ms

    let mut p1_samples = Vec::with_capacity(fix.rounds_txs.len() + 1);
    let mut closing_tx_sets: Vec<TxSet> = Vec::with_capacity(fix.rounds_txs.len() + 1);
    let mut deferred_queue: Vec<Vec<u8>> = Vec::new();
    let mut preverified_count = 0usize;
    let mut batch_wire_digest = [0u8; 32];

    for burst in &fix.rounds_txs {
        let tb = Instant::now();
        // Parallel signature pre-verification across 2ms micro-batches
        let all_sigs_valid = burst
            .par_iter()
            .all(|(_, tx, _)| verify_transaction_signature(tx).unwrap_or(false));
        assert!(
            all_sigs_valid,
            "Alphanet parallel Ed25519 sig preverify failed"
        );
        preverified_count += burst.len();

        // Pack & round-trip real `xrpl_overlay::TMTransactions` protobuf micro-batches (16 txs/frame)
        let mut round_tx_set = TxSet::new();
        for prev_deferred in deferred_queue.drain(..) {
            round_tx_set.insert_raw(prev_deferred).unwrap();
        }

        let mut wire_frame = Vec::with_capacity(burst.len() * 144);
        for chunk in burst.chunks(16) {
            let batch_msg = TMTransactions {
                transactions: chunk
                    .iter()
                    .map(|(arrival_ms, _tx, raw)| TMTransaction {
                        raw_transaction: raw.clone(),
                        status: TransactionStatus::TsNew,
                        receive_timestamp: None,
                        deferred: Some(*arrival_ms >= cutover_start_ms),
                    })
                    .collect(),
            };
            let encoded = batch_msg.to_proto_bytes();
            let decoded = TMTransactions::decode_proto(&encoded)
                .expect("TMTransactions protobuf decode must succeed");
            assert_eq!(decoded.transactions.len(), chunk.len());
            wire_frame.extend_from_slice(&encoded);
            for (dec_tx, (arrival_ms, _tx, raw)) in decoded.transactions.iter().zip(chunk.iter()) {
                assert_eq!(
                    dec_tx.raw_transaction.as_slice(),
                    raw.as_slice(),
                    "decoded TMTransaction raw_transaction must match original bytes"
                );
                assert_eq!(
                    dec_tx.deferred,
                    Some(*arrival_ms >= cutover_start_ms),
                    "decoded TMTransaction deferred flag must match adaptive cutover"
                );
                wire_frame.extend_from_slice(&dec_tx.raw_transaction);
                // Adaptive tx cutover: arrivals in final `effective_adaptive_cutover_ms` defer to next round!
                if *arrival_ms >= cutover_start_ms {
                    deferred_queue.push(dec_tx.raw_transaction.clone());
                } else {
                    round_tx_set
                        .insert_raw(dec_tx.raw_transaction.clone())
                        .unwrap();
                }
            }
        }
        if inject_regression_us > 0 {
            std::thread::sleep(Duration::from_micros(inject_regression_us));
        }
        batch_wire_digest = sha512_half(
            &[
                batch_wire_digest.as_slice(),
                sha512_half(&wire_frame).as_slice(),
            ]
            .concat(),
        );
        closing_tx_sets.push(round_tx_set);

        let dt_us = tb.elapsed().as_secs_f64() * 1_000_000.0;
        p1_samples.push(dt_us);
        all_batch_samples_us.push(dt_us);
    }
    // Drain final deferred cutover transactions into closing round N+1 so zero txs are dropped!
    if !deferred_queue.is_empty() {
        let tb = Instant::now();
        let mut tail_set = TxSet::new();
        for raw in deferred_queue.drain(..) {
            tail_set.insert_raw(raw).unwrap();
        }
        closing_tx_sets.push(tail_set);
        let dt_us = tb.elapsed().as_secs_f64() * 1_000_000.0;
        p1_samples.push(dt_us);
        all_batch_samples_us.push(dt_us);
    }
    let p1_elapsed = t_p1.elapsed();
    let (p1_b1, p1_c1) = alloc_snapshot();
    phases.insert(
        "preverify_2ms_microbatch_cutover".to_owned(),
        build_phase_metrics(
            preverified_count,
            &p1_samples,
            p1_elapsed,
            p1_b1 - p1_b0,
            p1_c1 - p1_c0,
            &batch_wire_digest,
        ),
    );

    // -----------------------------------------------------------------------
    // Phase 2: High-TPS Deferred-Flush Execution + SHAMap + Bonneville Commit
    // -----------------------------------------------------------------------
    let (p2_b0, p2_c0) = alloc_snapshot();
    let t_p2 = Instant::now();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir = std::env::temp_dir().join(format!(
        "challenger-pf-alphanet-{}-{nonce}",
        std::process::id()
    ));
    let _tmp_guard = TempDirGuard(tmp_dir.clone());
    let mut store_cfg = FlatStateConfig::new(&tmp_dir);
    store_cfg.sync = SyncMode::Never;
    let mut flat_store = FlatState::create(store_cfg).unwrap();
    let base_committed_root = flat_store
        .apply_ledger_with_header(fix.header.ledger_seq, &fix.base_entries, |root| {
            let mut h = fix.header.clone();
            h.account_hash = root;
            h.update_hash();
            h.encode_raw(false)
        })
        .unwrap();
    assert_eq!(
        base_committed_root,
        fix.base_state.root_hash(),
        "Bonneville base committed root must equal SHAMap base root"
    );
    let mut bonneville_roots_acc = base_committed_root;

    let engine = TransactionEngine::new();
    let rules = Rules::mainnet_defaults();
    let fees = FeeSettings::default();
    let mut running_state = fix.base_state.clone();
    let mut running_header = fix.header.clone();
    let mut p2_samples = Vec::with_capacity(closing_tx_sets.len());
    let mut executed_txs = 0usize;

    for (r_idx, tx_set) in closing_tx_sets.iter().enumerate() {
        let tb = Instant::now();
        let ordered = canonical_tx_order(tx_set).unwrap();

        let mut next_hdr = running_header.clone();
        next_hdr.ledger_seq += 1;
        next_hdr.parent_hash = running_header.hash;
        next_hdr.parent_close_time = running_header.close_time;
        // 350ms cadence: ~3 ledgers per wall-clock second
        next_hdr.close_time = fix.header.close_time + (((r_idx as u32) + 1) * 350) / 1_000;

        let mut view = OpenView::new_closing(&next_hdr, &running_state, rules.clone(), fees);
        view.set_deferred_flush(true).unwrap();

        let mut tx_tree = SHAMap::new(SHAMapKind::TransactionWithMeta);
        for item in &ordered {
            let tx = deserialize(&item.raw_tx).unwrap();
            let res = engine
                .apply_precomputed(
                    &mut view,
                    &tx,
                    item.tx_id,
                    Some(&item.raw_tx),
                    ApplyFlags::PREVERIFIED_SIG,
                )
                .unwrap();
            assert!(
                res.ter.is_tes_success(),
                "Alphanet tx failed in round {r_idx}: {:?}",
                res.ter
            );
            let meta_bytes = res
                .meta
                .as_ref()
                .and_then(|m| m.to_bytes().ok())
                .expect("closing ledger Alphanet tx must emit TxMeta");
            tx_tree
                .insert(
                    item.tx_id.0,
                    encode_tx_with_meta_leaf(&item.raw_tx, &meta_bytes),
                )
                .unwrap();
            executed_txs += 1;
        }
        view.flush_state().unwrap();

        let mut diff_batch = Vec::new();
        for d in running_state.diff(view.state_map()) {
            match d.kind {
                SHAMapDiffKind::Added | SHAMapDiffKind::Modified => {
                    if let Some(bytes) = view.state_map().get(&d.key) {
                        diff_batch.push((d.key, Some(bytes.to_vec())));
                    }
                }
                SHAMapDiffKind::Deleted => diff_batch.push((d.key, None)),
            }
        }
        let tx_root = tx_tree.root_hash();
        let seq = next_hdr.ledger_seq;
        let close_t = next_hdr.close_time;
        let parent_h = next_hdr.parent_hash;
        let parent_ct = next_hdr.parent_close_time;
        let drops = next_hdr.drops;
        let res_sec = next_hdr.close_time_resolution;

        let committed_root = flat_store
            .apply_ledger_with_header(seq, &diff_batch, |state_root| {
                let mut h = LedgerHeader::default();
                h.ledger_seq = seq;
                h.parent_hash = parent_h;
                h.parent_close_time = parent_ct;
                h.close_time = close_t;
                h.close_time_resolution = res_sec;
                h.drops = drops;
                h.account_hash = state_root;
                h.tx_hash = tx_root;
                h.update_hash();
                h.encode_raw(false)
            })
            .unwrap();

        let view_state_root = view.state_map().root_hash();
        assert_eq!(
            committed_root, view_state_root,
            "Bonneville committed state root must match SHAMap root in round {r_idx}"
        );
        bonneville_roots_acc =
            sha512_half(&[bonneville_roots_acc.as_slice(), committed_root.as_slice()].concat());

        next_hdr.account_hash = committed_root;
        next_hdr.tx_hash = tx_root;
        next_hdr.update_hash();
        let mut committed = view.state_map().snapshot();
        committed.set_immutable();
        running_state = committed;
        running_header = next_hdr;

        let dt_us = tb.elapsed().as_secs_f64() * 1_000_000.0;
        p2_samples.push(dt_us);
        all_batch_samples_us.push(dt_us);
    }
    assert_eq!(
        executed_txs, preverified_count,
        "adaptive cutover must execute 100% of preverified txs across rounds"
    );
    drop(flat_store);
    drop(_tmp_guard);

    let p2_elapsed = t_p2.elapsed();
    let (p2_b1, p2_c1) = alloc_snapshot();
    let p2_digest = sha512_half(
        &[
            running_header.hash.as_slice(),
            running_header.account_hash.as_slice(),
            running_header.tx_hash.as_slice(),
            bonneville_roots_acc.as_slice(),
        ]
        .concat(),
    );
    phases.insert(
        "high_tps_exec_shamap_commit".to_owned(),
        build_phase_metrics(
            executed_txs,
            &p2_samples,
            p2_elapsed,
            p2_b1 - p2_b0,
            p2_c1 - p2_c0,
            &p2_digest,
        ),
    );

    // -----------------------------------------------------------------------
    // Phase 3: Sub-Second 350ms Consensus Engine Rounds (Same-Second Finality)
    // -----------------------------------------------------------------------
    let (p3_b0, p3_c0) = alloc_snapshot();
    let t_p3 = Instant::now();
    let unl_pks: Vec<NodePublicKey> = fix.unl_keys.iter().map(|(pk, _)| *pk).collect();
    let start_s = running_header.close_time;
    let mut genesis = running_header.clone();
    genesis.validated = true;

    let mut c_engine = ConsensusEngine::new(
        ConsensusConfig {
            validator_keys: Some(fix.unl_keys[0].clone()),
            parms: parms.clone(),
            trusted_unl: unl_pks.clone(),
            proposing: true,
            require_trusted_proposals: true,
            validation_cookie: 350,
            quorum_override: None,
        },
        genesis.clone(),
        start_s,
        0,
    );
    assert!(c_engine.parms().is_subsecond());
    let mut remote_tracker = ValidationTracker::new(unl_pks, parms);
    remote_tracker.register_ledger_header(genesis.clone());

    let subsec_rounds = 30 * scale;
    let mut p3_samples = Vec::with_capacity(subsec_rounds);
    let mut mono_ms = 0u64;
    let mut prev = genesis;
    let empty_tx_id = TxSet::new().id();
    let mut subsec_val_digest = [0u8; 32];

    for r in 0..subsec_rounds {
        let tb = Instant::now();
        // 1. Open -> Establish after 170ms monotonic timer
        mono_ms += 170;
        let now_s = start_s + (mono_ms / 1_000) as u32;
        let _ = c_engine.timer_entry(now_s, mono_ms);
        assert_eq!(
            c_engine.phase(),
            ConsensusPhase::Establish,
            "Alphanet round {r} must transition Open -> Establish at 170ms"
        );

        // 4 remote UNL proposals
        for peer_idx in 1..fix.unl_keys.len() {
            let (pk, sk) = &fix.unl_keys[peer_idx];
            let prop =
                Proposal::new_initial(pk.node_id(), prev.hash256(), empty_tx_id, now_s, now_s);
            let signed_prop = PeerProposal::sign_new(prop, pk, sk).unwrap();
            let _ = c_engine.peer_proposal(now_s, signed_prop).unwrap();
        }

        // 2. Establish -> CloseLedger after 180ms monotonic (350ms total round!)
        mono_ms += 180;
        let now_s = start_s + (mono_ms / 1_000) as u32;
        let actions = c_engine.timer_entry(now_s, mono_ms);
        let close_req = actions
            .into_iter()
            .find_map(|a| match a {
                ConsensusAction::CloseLedger(req) => Some(req),
                _ => None,
            })
            .expect("Alphanet 350ms round must emit CloseLedger at 350ms");

        assert!(
            close_req.close_time.abs_diff(now_s) <= 10,
            "Alphanet close_time {} drifted from wall clock {now_s}",
            close_req.close_time
        );

        let mut closed = prev.clone();
        closed.ledger_seq += 1;
        closed.parent_hash = prev.hash;
        closed.parent_close_time = prev.close_time;
        closed.close_time = close_req.close_time;
        closed.close_time_resolution = close_req.close_time_resolution;
        closed.update_hash();

        let close_actions = c_engine
            .on_ledger_closed(now_s, mono_ms, closed.clone())
            .unwrap();
        let own_val = close_actions
            .into_iter()
            .find_map(|a| match a {
                ConsensusAction::BroadcastValidation(v) => Some(v),
                _ => None,
            })
            .expect("Alphanet 350ms validator must emit same-second BroadcastValidation");
        let own_val_hash = own_val.ledger_hash.0;
        remote_tracker.register_ledger_header(closed.clone());
        let status = remote_tracker.add(now_s, own_val);
        assert_eq!(
            status,
            xrpl_consensus::ValStatus::Current,
            "same-second subsecond validation must be accepted by SeqEnforcer"
        );

        let val_payload = ValidationPayload {
            ledger_seq: closed.ledger_seq,
            ledger_hash: closed.hash256(),
            signing_time: now_s,
            is_full: true,
            consensus_hash: Some(empty_tx_id),
            close_time: Some(closed.close_time),
            cookie: Some(350),
            validated_hash: None,
            load_fee: None,
            server_version: None,
            base_fee_drops: Some(10),
            reserve_base_drops: None,
            reserve_increment_drops: None,
            amendments: None,
        };
        let mut peer_val_statuses = Vec::with_capacity(fix.unl_keys.len());
        for peer_idx in 1..fix.unl_keys.len() {
            let (pk, sk) = &fix.unl_keys[peer_idx];
            let sv = SignedValidation::build_and_sign(&val_payload, pk, sk).unwrap();
            c_engine
                .validation_tracker_mut()
                .register_ledger_header(closed.clone());
            let st = c_engine.validation_tracker_mut().add(now_s, sv);
            peer_val_statuses.push(val_status_code(st));
        }

        subsec_val_digest = sha512_half(
            &[
                subsec_val_digest.as_slice(),
                closed.hash.as_slice(),
                own_val_hash.as_slice(),
                &close_req.close_time.to_le_bytes(),
                &[close_req.close_time_resolution, val_status_code(status)],
                &peer_val_statuses,
            ]
            .concat(),
        );
        let _ = c_engine.start_round(now_s, mono_ms, closed.hash256(), closed.clone(), &[], true);
        prev = closed;

        let dt_us = tb.elapsed().as_secs_f64() * 1_000_000.0;
        p3_samples.push(dt_us);
        all_batch_samples_us.push(dt_us);
    }
    let p3_elapsed = t_p3.elapsed();
    let (p3_b1, p3_c1) = alloc_snapshot();
    // 4 proposals + 5 validations (self + 4 peers) per 350ms round
    let p3_ops = subsec_rounds * 9;
    phases.insert(
        "subsecond_350ms_consensus_rounds".to_owned(),
        build_phase_metrics(
            p3_ops,
            &p3_samples,
            p3_elapsed,
            p3_b1 - p3_b0,
            p3_c1 - p3_c0,
            &subsec_val_digest,
        ),
    );

    let mode_elapsed = t_mode_start.elapsed();
    let (alloc_b1, alloc_c1) = alloc_snapshot();
    let total_alloc_bytes = alloc_b1 - alloc_b0;
    let total_alloc_count = alloc_c1 - alloc_c0;
    let total_ops = preverified_count + executed_txs + p3_ops;

    let mut digest_material = Vec::with_capacity(96);
    digest_material.extend_from_slice(&batch_wire_digest);
    digest_material.extend_from_slice(&p2_digest);
    digest_material.extend_from_slice(&subsec_val_digest);
    if inject_parity_flip {
        digest_material[0] ^= 0x01;
    }
    let state_digest = hex::encode(sha512_half(&digest_material));
    let expected = if scale == 1 {
        PINNED_ALPHANET_DIGEST_SCALE_1.map(str::to_owned)
    } else {
        None
    };
    let parity_ok = expected.as_ref().map(|exp| exp == &state_digest);

    let elapsed_s = mode_elapsed.as_secs_f64();
    let (p50_us, p99_us, max_us) = compute_percentiles(&all_batch_samples_us);

    ModeBenchmarkReport {
        mode_id: "alphanet_350ms".to_owned(),
        is_subsecond: true,
        config_summary: cfg_summary,
        total_ops,
        tx_ops: executed_txs,
        elapsed_ms: round3(elapsed_s * 1_000.0),
        ns_per_op: round3((elapsed_s * 1_000_000_000.0) / (total_ops as f64)),
        ns_per_tx: round3((elapsed_s * 1_000_000_000.0) / (executed_txs as f64)),
        ops_per_sec: round3((total_ops as f64) / elapsed_s),
        tx_per_sec: round3((executed_txs as f64) / elapsed_s),
        p50_us,
        p99_us,
        max_us,
        alloc_bytes: total_alloc_bytes,
        alloc_count: total_alloc_count,
        alloc_bytes_per_tx: round3((total_alloc_bytes as f64) / (executed_txs as f64)),
        alloc_count_per_tx: round3((total_alloc_count as f64) / (executed_txs as f64)),
        state_digest,
        expected_state_digest: expected,
        parity_ok,
        phases,
    }
}

// ---------------------------------------------------------------------------
// CLI Entrypoint & Cross-Mode Sandwich Isolation Check
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunMode {
    Mainnet,
    Alphanet,
    Both,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut run_mode = RunMode::Both;
    let mut scale = 1usize;
    let mut threads: Option<usize> = None;
    let mut json_out: Option<PathBuf> = None;
    let mut quiet = false;
    let mut inject_regression_us = 0u64;
    let mut inject_parity_flip = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--version-json" => {
                let prov = VersionProvenance {
                    schema_version: 2,
                    build_git_sha: BUILD_GIT_SHA.to_owned(),
                    build_git_dirty: build_git_dirty(),
                };
                println!("{}", serde_json::to_string(&prov).unwrap());
                return;
            }
            "--mode" => {
                i += 1;
                run_mode = match args.get(i).map(String::as_str) {
                    Some("mainnet") | Some("mainnet_rippled_modern") => RunMode::Mainnet,
                    Some("alphanet") | Some("alphanet_350ms") => RunMode::Alphanet,
                    Some("both") => RunMode::Both,
                    other => panic!("unknown --mode {other:?}; expected mainnet | alphanet | both"),
                };
            }
            "--scale" => {
                i += 1;
                scale = args[i]
                    .parse::<usize>()
                    .expect("valid --scale integer")
                    .max(1);
            }
            "--threads" => {
                i += 1;
                threads = Some(
                    args[i]
                        .parse::<usize>()
                        .expect("valid --threads integer")
                        .max(1),
                );
            }
            "--json" => {
                i += 1;
                json_out = Some(PathBuf::from(&args[i]));
            }
            "--quiet" => {
                quiet = true;
            }
            "--inject-regression-us" => {
                i += 1;
                inject_regression_us = args[i]
                    .parse::<u64>()
                    .expect("valid --inject-regression-us integer");
            }
            "--inject-parity-flip" => {
                inject_parity_flip = true;
            }
            other => panic!("unrecognized flag: {other}"),
        }
        i += 1;
    }

    if let Some(n_threads) = threads {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n_threads)
            .build_global()
            .expect("failed to configure Rayon global thread pool for --threads");
    }

    let check_worker_scales = || {
        rayon::broadcast(|_| current_codec_mantissa_scale())
            .into_iter()
            .all(|s| s == NumberMantissaScale::LargeLegacy)
    };

    let mut modes = BTreeMap::new();
    let mut isolation = None;

    match run_mode {
        RunMode::Mainnet => {
            let fix = build_mainnet_fixtures(scale);
            let rep = run_mainnet_workload(&fix, scale, inject_regression_us, inject_parity_flip);
            modes.insert(rep.mode_id.clone(), rep);
        }
        RunMode::Alphanet => {
            let fix = build_alphanet_fixtures(scale);
            let rep = run_alphanet_workload(&fix, scale, inject_regression_us, inject_parity_flip);
            modes.insert(rep.mode_id.clone(), rep);
        }
        RunMode::Both => {
            let mn_fix = build_mainnet_fixtures(scale);
            let al_fix = build_alphanet_fixtures(scale);

            let scale_before = current_codec_mantissa_scale();
            let workers_before = check_worker_scales();
            let mn_cfg_before = summarize_mode_config(
                &mainnet_rippled_modern_parms(),
                "ConsensusParms::rippled_modern",
            );

            // 1. Run Mainnet before Alphanet
            let mn_before =
                run_mainnet_workload(&mn_fix, scale, inject_regression_us, inject_parity_flip);
            let scale_mid = current_codec_mantissa_scale();
            let workers_mid = check_worker_scales();

            // 2. Run Alphanet 350ms sub-second high-TPS mode
            let al_rep =
                run_alphanet_workload(&al_fix, scale, inject_regression_us, inject_parity_flip);
            let scale_after_alpha = current_codec_mantissa_scale();
            let workers_after_alpha = check_worker_scales();

            // 3. Re-evaluate Mainnet defaults & re-run Mainnet after Alphanet to prove zero mode leakage!
            let mn_parms_after = mainnet_rippled_modern_parms();
            let mn_cfg_after =
                summarize_mode_config(&mn_parms_after, "ConsensusParms::rippled_modern");
            let mn_after =
                run_mainnet_workload(&mn_fix, scale, inject_regression_us, inject_parity_flip);
            let scale_final = current_codec_mantissa_scale();
            let workers_final = check_worker_scales();

            let overlay_default = default_overlay_config();
            let digest_identical = mn_before.state_digest == mn_after.state_digest;
            let mainnet_config_untouched = mn_cfg_before == mn_cfg_after
                && !mn_parms_after.is_subsecond()
                && mn_parms_after.enforce_resolution_idle_floor
                && !mn_parms_after.use_monotonic_idle_timer
                && !mn_parms_after.allow_subsecond_validation_signing_time
                && mn_parms_after.tx_cutover_before_close_ms == 0
                && mn_cfg_after.txrr2_enabled == EXPECTED_MAINNET_TXRR2_ENABLED
                && mn_cfg_after.tx_batch_linger_ms == EXPECTED_MAINNET_TX_BATCH_LINGER_MS
                && mn_cfg_after.max_tx_admit_per_sec == EXPECTED_MAINNET_MAX_TX_ADMIT_PER_SEC
                && mn_cfg_after.write_queue_max_bytes == EXPECTED_MAINNET_WRITE_QUEUE_MAX_BYTES
                && mn_cfg_after.txrr2_enabled == overlay_default.txrr2_enabled
                && mn_cfg_after.tx_batch_linger_ms
                    == overlay_default.tx_batch_linger.as_millis() as u64
                && mn_cfg_after.max_tx_admit_per_sec
                    == overlay_default.max_tx_admit_per_sec as usize
                && mn_cfg_after.write_queue_max_bytes == overlay_default.write_queue_max_bytes
                && mn_cfg_after.tx_set_node_cache_cap == MAINNET_TX_SET_NODE_CACHE_CAP;
            let alphanet_subsecond_isolated = al_rep.is_subsecond
                && !al_rep.config_summary.txrr2_enabled
                && al_rep.config_summary.tx_batch_linger_ms == ALPHANET_TX_BATCH_LINGER_MS
                && al_rep.config_summary.tx_set_node_cache_cap == ALPHANET_TX_SET_NODE_CACHE_CAP
                && al_rep.config_summary.effective_adaptive_cutover_ms == 95;
            let codec_mantissa_scale_restored = scale_before == NumberMantissaScale::LargeLegacy
                && scale_mid == NumberMantissaScale::LargeLegacy
                && scale_after_alpha == NumberMantissaScale::LargeLegacy
                && scale_final == NumberMantissaScale::LargeLegacy;
            let codec_worker_threads_restored =
                workers_before && workers_mid && workers_after_alpha && workers_final;

            let zero_mode_leakage = digest_identical
                && mainnet_config_untouched
                && alphanet_subsecond_isolated
                && codec_mantissa_scale_restored
                && codec_worker_threads_restored;

            let checks = vec![
                format!(
                    "mainnet_state_digest_sandwich_equal={digest_identical} ({})",
                    mn_after.state_digest
                ),
                format!("alphanet_state_digest={}", al_rep.state_digest),
                format!("mainnet_rippled_modern_defaults_untouched={mainnet_config_untouched}"),
                format!("alphanet_350ms_subsecond_tuning_isolated={alphanet_subsecond_isolated}"),
                format!(
                    "codec_thread_local_mantissa_scale_restored={codec_mantissa_scale_restored}"
                ),
                format!(
                    "codec_rayon_worker_threads_mantissa_scale_restored={codec_worker_threads_restored}"
                ),
            ];

            isolation = Some(IsolationReport {
                checked: true,
                zero_mode_leakage,
                mainnet_digest_before_alphanet: mn_before.state_digest.clone(),
                mainnet_digest_after_alphanet: mn_after.state_digest.clone(),
                alphanet_digest: al_rep.state_digest.clone(),
                mainnet_config_untouched,
                alphanet_subsecond_isolated,
                codec_mantissa_scale_restored,
                codec_worker_threads_restored,
                checks,
            });

            modes.insert(mn_before.mode_id.clone(), mn_before);
            modes.insert(al_rep.mode_id.clone(), al_rep);
        }
    }

    let envelope = FactoryBenchEnvelope {
        schema_version: 2,
        build_git_sha: BUILD_GIT_SHA.to_owned(),
        build_git_dirty: build_git_dirty(),
        rayon_threads: rayon::current_num_threads(),
        scale,
        modes,
        isolation,
    };

    let serialized = serde_json::to_string_pretty(&envelope).unwrap();
    if let Some(path) = json_out {
        if path.as_os_str() == "-" {
            println!("{serialized}");
        } else {
            std::fs::write(&path, &serialized).unwrap();
            if !quiet {
                eprintln!("perf-factory-bench wrote {}", path.display());
            }
        }
    } else {
        println!("{serialized}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_cutover_bounds_match_validator_invariants() {
        assert_eq!(compute_adaptive_tx_cutover_ms(0, 3_000, &[100, 200]), 0);
        assert_eq!(compute_adaptive_tx_cutover_ms(95, 170, &[]), 95);
        assert_eq!(compute_adaptive_tx_cutover_ms(160, 170, &[]), 125);
        assert_eq!(compute_adaptive_tx_cutover_ms(95, 45, &[100, 150]), 0);
        assert_eq!(
            compute_adaptive_tx_cutover_ms(95, 170, &[0, 97, 173, 181]),
            101
        );
        assert_eq!(
            compute_adaptive_tx_cutover_ms(95, 170, &[0, 97, 173, 59_000]),
            101
        );
        assert_eq!(
            compute_adaptive_tx_cutover_ms(95, 170, &[500, 900, 1_200, 5_000]),
            125
        );
        // Unclamped runway test (`open_floor_ms = 600`, `max_safe = 555`): verifies the
        // 1,000 ms RTT sample cap returns `1000 / 2 + 15 = 515` (not `555`).
        assert_eq!(
            compute_adaptive_tx_cutover_ms(95, 600, &[5_000, 5_000, 5_000, 5_000]),
            515
        );
    }

    #[test]
    fn dual_mode_pinned_digests_and_sandwich_isolation() {
        let mn_fix = build_mainnet_fixtures(1);
        let al_fix = build_alphanet_fixtures(1);

        let scale_before = current_codec_mantissa_scale();
        let mn_before = run_mainnet_workload(&mn_fix, 1, 0, false);
        assert_eq!(
            mn_before.parity_ok,
            Some(true),
            "Mainnet pinned parity digest mismatch"
        );
        assert!(!mn_before.is_subsecond);
        assert_eq!(
            mn_before.expected_state_digest.as_deref(),
            PINNED_MAINNET_DIGEST_SCALE_1
        );

        let al_rep = run_alphanet_workload(&al_fix, 1, 0, false);
        assert_eq!(
            al_rep.parity_ok,
            Some(true),
            "Alphanet pinned parity digest mismatch"
        );
        assert!(al_rep.is_subsecond);
        assert_eq!(
            al_rep.expected_state_digest.as_deref(),
            PINNED_ALPHANET_DIGEST_SCALE_1
        );

        // Re-run Mainnet after Alphanet to confirm zero cross-mode leakage
        let mn_after = run_mainnet_workload(&mn_fix, 1, 0, false);
        assert_eq!(mn_before.state_digest, mn_after.state_digest);
        assert_eq!(current_codec_mantissa_scale(), scale_before);
        let mn_parms_after = mainnet_rippled_modern_parms();
        assert!(!mn_parms_after.is_subsecond());
        assert_eq!(mn_parms_after.tx_cutover_before_close_ms, 0);
    }

    #[test]
    fn parity_flip_fault_injection_triggers_parity_failure() {
        let mn_fix = build_mainnet_fixtures(1);
        let flipped = run_mainnet_workload(&mn_fix, 1, 0, true);
        assert_eq!(flipped.parity_ok, Some(false));
        assert_ne!(
            Some(flipped.state_digest.as_str()),
            PINNED_MAINNET_DIGEST_SCALE_1
        );
    }

    #[test]
    fn overlay_defaults_and_validator_tuning_literals_hold() {
        let cfg = default_overlay_config();
        assert!(cfg.txrr2_enabled);
        assert_eq!(cfg.tx_batch_linger, Duration::from_millis(5));
        assert_eq!(cfg.max_tx_admit_per_sec, 2_048);
        assert_eq!(cfg.write_queue_max_bytes, 16 * 1024 * 1024);

        let mn = summarize_mode_config(&mainnet_rippled_modern_parms(), "mainnet");
        assert!(!mn.is_subsecond);
        assert!(mn.txrr2_enabled);
        assert_eq!(mn.tx_batch_linger_ms, 5);
        assert_eq!(mn.max_tx_admit_per_sec, 2_048);
        assert_eq!(mn.tx_set_node_cache_cap, 8_192);
        assert_eq!(mn.write_queue_max_bytes, 16 * 1024 * 1024);

        let al = summarize_mode_config(&alphanet_350ms_parms(), "alphanet");
        assert!(al.is_subsecond);
        assert!(!al.txrr2_enabled);
        assert_eq!(al.tx_batch_linger_ms, 2);
        assert_eq!(al.max_tx_admit_per_sec, 16_384);
        assert_eq!(al.tx_set_node_cache_cap, 32_768);
        assert_eq!(al.write_queue_max_bytes, 32 * 1024 * 1024);
    }

    #[test]
    fn unpinned_scale_reports_none_parity_ok() {
        let mn_fix = build_mainnet_fixtures(2);
        let rep = run_mainnet_workload(&mn_fix, 2, 0, false);
        assert_eq!(rep.expected_state_digest, None);
        assert_eq!(rep.parity_ok, None);
    }
}
