//! `ValidatorNode` async Tokio coordinator wiring overlay, RCPA consensus,
//! transaction pool/relay, `LedgerManager`, `SyncEngine`, and RPC commands.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};
use xrpl_codec::{deserialize, sf, K_MAX_NATIVE_N};
use xrpl_consensus::{
    AvalancheState, CloseLedgerRequest, ConsensusAction, ConsensusConfig, ConsensusEngine,
    ConsensusError, ConsensusMode, ConsensusPhase, PeerProposal, Proposal, SeqProxy,
    SignedValidation, TxSet,
};
use xrpl_crypto::{sha512_half, AccountId, Hash256, NodePublicKey};
use xrpl_nodestore::LedgerSnapshot;
use xrpl_overlay::handshake::RIPPLE_EPOCH_UNIX_OFFSET;
use xrpl_overlay::messages::{
    NodeEvent, NodeStatus, PeerMessage, TMEndpointV2, TMEndpoints, TMManifest, TMManifests,
    TMProposeSet, TMStatusChange, TMTransaction, TMValidation, TransactionStatus, TxSetStatus,
};
use xrpl_overlay::{
    CrawlServerInfo, OverlayConfig, OverlayEvent, OverlayEventReceiver, OverlayHandle,
    OverlayManager, PeerDirection, PeerId, PeerState, TrackingState,
};
use xrpl_shamap::{LedgerHeader, SHAMapKind};
use xrpl_tx_engine::{
    is_pseudo_tx, AmendmentRegistry, ApplyFlags, ApplyResult, OpenView, ReadView,
    TransactionEngine, TxEngineError, TER,
};

use crate::config::ValidatorConfig;
use crate::decider_plugin::DeciderPlugin;
use crate::error::ValidatorError;
pub use crate::handle::ValidatorHandle;
use crate::handle::{
    build_published_tip, build_published_tip_with_prev, CachedTelemetry, PublishedTip,
    QueuedCommand, ValidatedTxStreamItem, WsBroadcastChannels,
};
use crate::ledger_store::{
    ExecutedLedgerClose, LedgerManager, PersistedLedger, PreparedLedgerStore, StoreJobKind,
    SwitchLclResult,
};
use crate::rpc::{spawn_rpc_server, RpcRuntimeMetrics};
use crate::sync::{
    serve_get_ledger_from_flat, serve_get_ledger_from_store, CompletedSync, FetchEvent,
    GetLedgerReply, SyncEngine,
};
use crate::telemetry::{
    message_type_wire_name, read_process_memory_bytes, render_prometheus_metrics,
    AcquiringLedgerEntry, AmendmentItem, AmendmentsSummary, AmendmentsTelemetry,
    AvalancheStageThreshold, AvalancheThresholds, ConsensusTelemetry, DisputeEntry, FeeTelemetry,
    FlagLedgerCountdown, GossipEfficiencyTelemetry, LedgerSummary, LedgerTelemetry, NodeTelemetry,
    OpenLedgerTelemetry, OverlayMessageCounters, OverlayTelemetry, PeerTelemetry, ProposalEntry,
    RuntimeTelemetry, TelemetrySnapshot, TrustedValidatorEntry, ValidationEntry,
    ValidationRaceTracker, CORE_OVERLAY_MESSAGE_TYPES,
};
use crate::tx_queue::TxQueue;
use crate::validator_list::{fetch_periodically, ValidatorList};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Canonical sub-second operating-mode predicate matching `ConsensusParms::validate()`:
/// returns `true` iff the minimum target block time (`min(idle, min_close) + min_consensus`)
/// is strictly below 1,000 ms. Used uniformly across startup overlay/cache sizing and
/// runtime mempool, replay-budget, and speculative-apply logic.
pub(crate) const fn is_subsecond_parms(parms: &xrpl_consensus::ConsensusParms) -> bool {
    parms.is_subsecond()
}

/// Applies sub-second (<1s block time) overlay tuning to `overlay_cfg`: disables `txrr2=1`
/// short-ID pull gossip in favor of 0.5-RTT eager push with 2ms micro-batching, caps eager
/// fanout at 16 (outbound validator peers prioritized ahead of inbound observers), and scales
/// `global_write_queue_max_bytes` proportionally with the 32 MiB per-peer write queue.
pub(crate) fn apply_subsecond_overlay_tuning(overlay_cfg: &mut OverlayConfig) {
    overlay_cfg.txrr2_enabled = false;
    overlay_cfg.tx_relay_fanout = 0;
    overlay_cfg.tx_batch_linger = Duration::from_millis(2);
    overlay_cfg.ping_interval = Duration::from_secs(5);
    overlay_cfg.max_tx_admit_per_sec = 16_384;
    overlay_cfg.write_queue_capacity = overlay_cfg.write_queue_capacity.max(512);
    overlay_cfg.write_queue_max_bytes = overlay_cfg.write_queue_max_bytes.max(32 * 1024 * 1024);
    overlay_cfg.global_write_queue_max_bytes = overlay_cfg
        .global_write_queue_max_bytes
        .max(256 * 1024 * 1024);
    overlay_cfg.event_channel_capacity = overlay_cfg.event_channel_capacity.max(2_048);
    overlay_cfg.subsecond_bulk_isolation = true;
}

/// Hard per-account cap on `ter`-retry transactions held in `held_txs` so a single account
/// cannot flood `held_txs` with future-sequence transactions and starve open-ledger replay.
pub(crate) const MAX_HELD_TXS_PER_ACCOUNT: usize = 32;

/// Max bytes of newly-submitted local RPC transactions admitted directly into a single
/// sub-second open round before pacing remaining burst transactions across subsequent
/// rounds via `deferred_txs` (broadcasting each paced batch when admitted to its round).
/// Keeps a single-node burst (e.g. 100x 3.8 KiB ML-DSA-44 PQ transactions) bounded per
/// round so transcontinental validators do not split a closing tx_set over multi-RTT WAN
/// propagation delays.
pub(crate) const SUBSECOND_OPEN_ROUND_LOCAL_RPC_MAX_BYTES: usize = 40 * 1024;
/// Maximum aggregate bytes of unbroadcast paced local-RPC transactions allowed in
/// `deferred_txs` at once (512 KiB, well inside the 23-round drain capacity of the 3x
/// deferred TTL window with packing headroom so accepted transactions never silently
/// expire before their initial broadcast).
pub(crate) const SUBSECOND_MAX_PACED_BACKLOG_BYTES: usize = 512 * 1024;

/// Work item delivered to the off-loop WebSocket proposed-transaction broadcaster.
pub(crate) struct WsProposedTxWorkItem {
    tx_id: Hash256,
    tx_obj: xrpl_codec::STObject,
    acct: AccountId,
    engine_result: String,
    // Current (open) ledger index, emitted as xrpld's `ledger_current_index`.
    ledger_current_index: u32,
}

fn format_and_send_proposed_tx(
    ws_streams: &WsBroadcastChannels,
    tx_id: Hash256,
    tx_obj: &xrpl_codec::STObject,
    acct: AccountId,
    engine_result: &str,
    ledger_current_index: u32,
) {
    if ws_streams.proposed_tx_tx.receiver_count() == 0 {
        return;
    }
    if let Ok(mut tx_val) = xrpl_codec::stobject_to_json(tx_obj) {
        let mut accts = Vec::with_capacity(2);
        accts.push(acct);
        if let Some(dest) = tx_obj.get_account(&xrpl_codec::sf::DESTINATION) {
            if dest != acct {
                accts.push(dest);
            }
        }
        if let Some(obj) = tx_val.as_object_mut() {
            obj.insert(
                "hash".to_owned(),
                serde_json::Value::String(hex::encode_upper(tx_id.0)),
            );
        }
        // Match xrpld's proposed-transaction stream: status "proposed" plus the
        // numeric result code and human message beside the token.
        let ter = TER::from_token(engine_result);
        let mut ev = serde_json::Map::new();
        ev.insert("type".to_owned(), serde_json::json!("transaction"));
        ev.insert("status".to_owned(), serde_json::json!("proposed"));
        ev.insert("validated".to_owned(), serde_json::json!(false));
        ev.insert("engine_result".to_owned(), serde_json::json!(engine_result));
        if let Some(ter) = ter {
            ev.insert(
                "engine_result_code".to_owned(),
                serde_json::json!(ter.code()),
            );
            ev.insert(
                "engine_result_message".to_owned(),
                serde_json::json!(ter.human()),
            );
        }
        // Match xrpld: the proposed-transaction stream carries the current (open) ledger index.
        ev.insert(
            "ledger_current_index".to_owned(),
            serde_json::json!(ledger_current_index),
        );
        ev.insert("transaction".to_owned(), tx_val);
        let ev = serde_json::Value::Object(ev);
        if let Ok(text) = serde_json::to_string(&ev) {
            let _ = ws_streams.send_proposed_tx_budgeted(text, accts.into());
        }
    }
}

/// Runs the off-loop WebSocket proposed-transaction formatter so consensus admission
/// never performs synchronous JSON serialization on the consensus event loop.
async fn run_ws_proposed_tx_worker(
    mut rx: mpsc::Receiver<WsProposedTxWorkItem>,
    ws_streams: WsBroadcastChannels,
) {
    while let Some(item) = rx.recv().await {
        format_and_send_proposed_tx(
            &ws_streams,
            item.tx_id,
            &item.tx_obj,
            item.acct,
            &item.engine_result,
            item.ledger_current_index,
        );
    }
}

/// Work item delivered to the off-loop WebSocket validated-transaction broadcaster.
pub(crate) enum WsTxWorkItem {
    // (ledger hash, ledger sequence, transaction map, ledger close time, network id)
    // close_time + network_id let the validated-tx stream emit xrpld's `close_time_iso`
    // and `ctid`; network_id is the node's configured id (0 when unset, e.g. Mainnet).
    Ledger(Hash256, u32, Arc<xrpl_shamap::SHAMap>, u32, u32),
    Gap,
    Idle(u64),
}

/// Runs the off-loop WebSocket validated-transaction worker, emitting `ValidatedTxStreamItem::Gap`
/// strictly in-order whenever an explicit `Gap` sentinel is received, a non-contiguous ledger
/// sequence arrives, or a gap was signaled while the work queue was full.
async fn run_ws_tx_worker(
    mut ws_tx_work_rx: mpsc::Receiver<WsTxWorkItem>,
    ws_streams: WsBroadcastChannels,
    pending_gap: Arc<AtomicU64>,
) {
    let mut last_emitted_seq: Option<u32> = None;
    while let Some(item) = ws_tx_work_rx.recv().await {
        if ws_streams.validated_tx_tx.receiver_count() == 0 {
            last_emitted_seq = None;
            pending_gap.store(0, Ordering::Release);
            continue;
        }
        match item {
            WsTxWorkItem::Idle(idle_gen) => {
                // Reset continuity and clear only gaps from at or before this Idle generation,
                // preserving any genuine newer gap signaled after a new subscriber joined.
                last_emitted_seq = None;
                // `try_update` (the non-deprecated name) is only stable since 1.95; MSRV is 1.89.
                #[allow(deprecated)]
                let _ = pending_gap.fetch_update(Ordering::AcqRel, Ordering::Acquire, |g| {
                    (g != 0 && g <= idle_gen).then_some(0)
                });
            }
            WsTxWorkItem::Gap => {
                pending_gap.store(0, Ordering::Release);
                last_emitted_seq = None;
                let _ = ws_streams.validated_tx_tx.send(ValidatedTxStreamItem::Gap);
            }
            WsTxWorkItem::Ledger(ledger_hash, ledger_seq, tx_map, close_time, network_id) => {
                if let Some(prev) = last_emitted_seq {
                    if ledger_seq != prev.saturating_add(1) {
                        pending_gap.store(0, Ordering::Release);
                        let _ = ws_streams.validated_tx_tx.send(ValidatedTxStreamItem::Gap);
                    }
                }
                let ws_out = ws_streams.clone();
                match tokio::task::spawn_blocking(move || {
                    publish_validated_txs_blocking(
                        ledger_hash,
                        ledger_seq,
                        &tx_map,
                        close_time,
                        network_id,
                        &ws_out,
                    )
                })
                .await
                {
                    Ok(true) => {
                        last_emitted_seq = Some(ledger_seq);
                    }
                    Ok(false) => {
                        last_emitted_seq = None;
                    }
                    Err(_) => {
                        last_emitted_seq = None;
                        let _ = ws_streams.validated_tx_tx.send(ValidatedTxStreamItem::Gap);
                    }
                }
            }
        }
        if ws_tx_work_rx.is_empty() && pending_gap.swap(0, Ordering::AcqRel) != 0 {
            last_emitted_seq = None;
            let _ = ws_streams.validated_tx_tx.send(ValidatedTxStreamItem::Gap);
        }
    }
}

const CONSENSUS_TICK_MS: u64 = 50;

/// Known Challenger Mainnet validator master + ephemeral signing keys so non-proposing
/// observer hubs can measure Challenger's public-P2P `TMValidation` arrival rank against
/// the 35 UNL validators (telemetry-only; never added to UNL consensus quorum).
const CHALLENGER_TRACKED_KEYS: [&str; 2] = [
    "nHU4DKb6wu2yR3qBWLHLQQ1h2BGXBxmP4aHy9LLiji4ZF3h6hmy2",
    "n9K87xnf5HfhuZSheKohs3yGifz3qnXd5ytye9CcgbgVqapDPStT",
];
const STANDALONE_TX_BATCH_MS: u64 = 250;
const STANDALONE_IDLE_CLOSE_MS: u64 = 2_000;
const PEER_RECONNECT_INTERVAL_MS: u64 = 1_500;
const MAX_SEEN_CACHE: usize = 16_384;
/// Expanded `seen_txs` dedup capacity for sub-second high-TPS mode (`131_072` ≈ 13 s at 10k TPS).
const SUBSECOND_MAX_SEEN_CACHE: usize = 131_072;

/// Dedicated Rayon thread pool for P2P signature pre-verification and open-view replay,
/// isolated from the global Rayon pool used by Block-STM ledger closes so inbound signature
/// bursts never delay 350 ms consensus closes.
pub(crate) fn sig_verify_pool() -> &'static rayon::ThreadPool {
    static POOL: std::sync::OnceLock<rayon::ThreadPool> = std::sync::OnceLock::new();
    POOL.get_or_init(|| {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let threads = (cores / 2).clamp(2, 8);
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|i| format!("sig-verify-{i}"))
            .build()
            .expect("failed to build dedicated sig-verify Rayon pool")
    })
}

/// Dedicated Rayon thread pool for admin RPC `submit_batch` decoding and signature
/// pre-verification, isolated from both the global Block-STM pool and `sig_verify_pool()`
/// so RPC bursts can never stall the consensus event loop's P2P signature verification.
pub(crate) fn rpc_verify_pool() -> &'static rayon::ThreadPool {
    static POOL: std::sync::OnceLock<rayon::ThreadPool> = std::sync::OnceLock::new();
    POOL.get_or_init(|| {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let threads = (cores / 2).clamp(2, 8);
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|i| format!("rpc-verify-{i}"))
            .build()
            .expect("failed to build dedicated rpc-verify Rayon pool")
    })
}
/// Refresh interval for the lock-free `watch` telemetry cache served to `/api/telemetry` & `/metrics`.
const TELEMETRY_PUBLISH_INTERVAL_MS: u64 = 500;
/// Maximum queued consensus-priority overlay events before shedding excess traffic.
const MAX_CONSENSUS_OVERLAY_QUEUE: usize = 2048;
/// Maximum queued bytes for consensus-priority overlay events before shedding.
const MAX_CONSENSUS_OVERLAY_QUEUE_BYTES: usize = 8 * 1024 * 1024;
/// Expanded consensus-priority overlay byte cap in sub-second high-TPS mode.
const SUBSECOND_MAX_CONSENSUS_OVERLAY_QUEUE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum consecutive consensus overlay events processed before returning to `tokio::select!`.
const MAX_CONSENSUS_OVERLAY_BURST: usize = 32;
/// Maximum queued `LedgerData` replies (TxSet chunks & sync nodes) isolated from tx gossip.
const MAX_LEDGER_DATA_OVERLAY_QUEUE: usize = 4096;
/// Maximum queued bytes for `LedgerData` overlay events before shedding.
const MAX_LEDGER_DATA_OVERLAY_QUEUE_BYTES: usize = 28 * 1024 * 1024;
/// Expanded `LedgerData` overlay byte cap in sub-second high-TPS mode.
const SUBSECOND_MAX_LEDGER_DATA_OVERLAY_QUEUE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum consecutive `LedgerData` replies processed before re-checking consensus ticks/messages.
const MAX_LEDGER_DATA_OVERLAY_BURST: usize = 16;
/// Maximum queued non-consensus bulk overlay events (`Transaction`, `GetLedger`, etc.) before shedding.
const MAX_BULK_OVERLAY_QUEUE: usize = 4096;
/// Maximum queued bytes for non-consensus bulk overlay events before shedding.
const MAX_BULK_OVERLAY_QUEUE_BYTES: usize = 28 * 1024 * 1024;
/// Expanded bulk overlay byte cap in sub-second high-TPS mode.
const SUBSECOND_MAX_BULK_OVERLAY_QUEUE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum consecutive bulk overlay events processed before re-checking higher-priority lanes.
const MAX_BULK_OVERLAY_BURST: usize = 16;
/// Maximum number of already-signature-verified transactions buffered in
/// `verified_tx_requeue` across elapsed-time admission slice yields.
const MAX_VERIFIED_TX_REQUEUE: usize = 1024;
/// Maximum aggregate raw transaction bytes buffered in `verified_tx_requeue`.
const MAX_VERIFIED_TX_REQUEUE_BYTES: usize = 8 * 1024 * 1024;

/// Already-signature-verified inbound transaction yielded when an admission slice
/// hits its elapsed-time budget. Stored strictly in-memory on `NodeRuntime` (never
/// serialized to or trusted from the wire) so subsequent ticks admit it with
/// `ApplyFlags::PREVERIFIED_SIG` without re-verifying signatures.
pub(crate) struct VerifiedRequeuedTx {
    pub(crate) peer_id: PeerId,
    pub(crate) tx_id: Hash256,
    pub(crate) tx_msg: TMTransaction,
    pub(crate) tx_obj: xrpl_codec::STObject,
    pub(crate) rules_fingerprint: Option<u64>,
}
/// Maximum transactions admitted to the open/deferred transaction pool per round.
pub(crate) const MAX_OPEN_TXS: usize = 1024;
/// Expanded open/deferred transaction pool cap in sub-second high-TPS mode.
pub(crate) const SUBSECOND_MAX_OPEN_TXS: usize = 32_768;
/// Hard byte cap for each of `deferred_txs` and `held_txs` on Mainnet.
pub(crate) const MAX_TX_POOL_BYTES: usize = 16 * 1024 * 1024;
/// Expanded byte cap for each of `deferred_txs` and `held_txs` in sub-second high-TPS mode.
pub(crate) const SUBSECOND_MAX_TX_POOL_BYTES: usize = 64 * 1024 * 1024;
/// Maximum FIFO-buffered closed ledger persistence jobs when `store_tx` is temporarily full.
const MAX_PENDING_STORE_QUEUE: usize = 64;

/// Two-generation rotating dedup set that avoids sudden full-cache clears.
pub(crate) struct RotatingSet<T> {
    current: HashSet<T>,
    previous: HashSet<T>,
    max_gen: usize,
}

impl<T: Eq + std::hash::Hash> RotatingSet<T> {
    fn new(max_total: usize) -> Self {
        Self {
            current: HashSet::new(),
            previous: HashSet::new(),
            max_gen: (max_total / 2).max(1),
        }
    }

    fn len(&self) -> usize {
        self.current.len() + self.previous.len()
    }

    pub(crate) fn contains(&self, key: &T) -> bool {
        self.current.contains(key) || self.previous.contains(key)
    }

    pub(crate) fn insert(&mut self, key: T) -> bool {
        if self.contains(&key) {
            return false;
        }
        if self.current.len() >= self.max_gen {
            self.previous = std::mem::take(&mut self.current);
        }
        self.current.insert(key)
    }

    pub(crate) fn remove(&mut self, key: &T) -> bool {
        let r1 = self.current.remove(key);
        let r2 = self.previous.remove(key);
        r1 || r2
    }
}

/// Running validator instance owning background tasks until [`RunningValidator::shutdown`] is awaited.
#[derive(Debug)]
pub struct RunningValidator {
    handle: ValidatorHandle,
    node_task: JoinHandle<Result<(), ValidatorError>>,
    connector_task: Option<JoinHandle<()>>,
    rpc_task: Option<JoinHandle<()>>,
    ws_task: Option<JoinHandle<()>>,
}

impl RunningValidator {
    /// Returns a cloneable [`ValidatorHandle`].
    #[must_use]
    pub fn handle(&self) -> ValidatorHandle {
        self.handle.clone()
    }

    /// Gracefully stops the RPC server, WS server, peer connector, overlay, and `NodeStore`.
    pub async fn shutdown(self) -> Result<(), ValidatorError> {
        self.handle.trigger_shutdown();
        if let Some(t) = self.ws_task {
            let _ = t.await;
        }
        if let Some(t) = self.rpc_task {
            let _ = t.await;
        }
        if let Some(t) = self.connector_task {
            let _ = t.await;
        }
        match self.node_task.await {
            Ok(res) => res,
            Err(e) => Err(ValidatorError::Startup(format!("node task panicked: {e}"))),
        }
    }
}

/// Async XRPL validator node coordinator (`ValidatorNode`).
pub struct ValidatorNode;

impl ValidatorNode {
    /// Initializes storage, overlay, consensus, and optional JSON-RPC server, and spawns the
    /// coordinator event loop.
    pub async fn start(cfg: ValidatorConfig) -> Result<RunningValidator, ValidatorError> {
        let mut ledger_mgr = LedgerManager::open_or_init(&cfg)?;
        let (lcl_seq, lcl_hash) = ledger_mgr.lcl();
        let bootstrap = if lcl_seq == 0 {
            cfg.bootstrap_ledger
        } else {
            None
        };
        let lcl_header = if bootstrap.is_none() {
            Some(ledger_mgr.get_header(&lcl_hash).ok_or_else(|| {
                ValidatorError::Database("current LCL header missing from store".to_owned())
            })?)
        } else {
            None
        };

        // Plain-TCP Session-Signature alignment with e2e/harness/overlay.py:736.
        let mut overlay_cfg = OverlayConfig::new(
            cfg.node_public_key,
            cfg.node_private_key.clone(),
            cfg.peer_addr,
        );
        #[cfg(test)]
        {
            overlay_cfg.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
        }
        overlay_cfg.transport_mode = cfg.peer_transport;
        overlay_cfg.network_id = cfg.network_id;
        overlay_cfg.max_peers = cfg.peers_max;
        overlay_cfg.max_inbound_peers = if cfg.peer_private && cfg.ips_fixed.is_empty() {
            Some(0)
        } else {
            cfg.peers_max_inbound
        };
        overlay_cfg.peer_private = cfg.peer_private;
        overlay_cfg.crawl_enabled = cfg.crawl_enabled;
        overlay_cfg.crawl_overlay = cfg.crawl_overlay;
        overlay_cfg.crawl_server = cfg.crawl_server;
        overlay_cfg.crawl_unl = cfg.crawl_unl;
        overlay_cfg.server_domain = cfg.server_domain.clone();
        overlay_cfg.tx_relay_fanout = 0;
        // On sub-second consensus networks (<1s target block time), disable `txrr2=1`
        // short-ID pull gossip and use direct eager push (`try_send_tx` with 2ms
        // micro-batching), targeting approximately 0.5 RTT propagation to eligible
        // peers (plus batching, queueing, and transport overhead) rather than falling
        // back to 1.5-RTT `TMHaveShortTxs` -> `TMGetShortTxs` -> `TMTransactions` pull
        // once >4 peers (e.g. a local observer) are connected. Cap eager fanout at 16
        // (outbound validator peers prioritized ahead of inbound observers) and scale
        // `global_write_queue_max_bytes` proportionally with the 32 MiB per-peer queue
        // so slow inbound peers cannot exhaust global bulk write budgets or amplify
        // per-peer zstd compression CPU.
        // Traditional Mainnet (`!is_subsecond`) keeps `txrr2=1` enabled for duplicate-tx
        // bandwidth savings across 50+ peers.
        let is_subsecond = is_subsecond_parms(&cfg.effective_consensus_parms());
        if is_subsecond {
            ledger_mgr.set_tx_set_node_cache_cap(32_768);
            apply_subsecond_overlay_tuning(&mut overlay_cfg);
        }
        if let Some(header) = &lcl_header {
            overlay_cfg.closed_ledger = Some(lcl_hash);
            overlay_cfg.previous_ledger = Some(Hash256(header.parent_hash));
            overlay_cfg.closed_ledger_seq = Some(lcl_seq);
        }

        let (overlay, overlay_rx) = OverlayManager::start(overlay_cfg).await?;
        let local_peer_addr = overlay.local_addr();

        let (proposing, validator_keys) = if let Some(vk) = &cfg.validator_keys {
            (true, Some((vk.public_key, vk.private_key.clone())))
        } else if cfg.standalone {
            (
                true,
                Some((cfg.node_public_key, cfg.node_private_key.clone())),
            )
        } else {
            (false, None)
        };

        let mut trusted_unl = cfg.validators.clone();
        if (cfg.standalone || cfg.quorum_override == Some(1)) && trusted_unl.is_empty() {
            if let Some((pk, _)) = &validator_keys {
                trusted_unl.push(*pk);
            }
        }

        let parms = cfg.effective_consensus_parms();
        parms.validate().map_err(|msg| {
            ValidatorError::Config(format!("invalid consensus parameters: {msg}"))
        })?;
        let consensus_cfg = ConsensusConfig {
            validator_keys: validator_keys.clone(),
            parms,
            trusted_unl: trusted_unl.clone(),
            proposing,
            require_trusted_proposals: !trusted_unl.is_empty(),
            validation_cookie: 1,
            quorum_override: cfg.quorum_override,
        };

        let boot_instant = Instant::now();
        let now_s = ripple_epoch_now_u32();
        let initial_header = lcl_header.clone().unwrap_or_default();
        let boot_seq = initial_header.ledger_seq;
        let mut engine = ConsensusEngine::new(consensus_cfg, initial_header, now_s, 0);
        if let Some((last_seq, last_time)) = load_last_signed_validation(&cfg.resolved_node_db_path)
        {
            engine.seed_last_validation(last_seq, last_time);
            if boot_seq > 0 && boot_seq < last_seq {
                warn!(
                    boot_seq,
                    last_seq,
                    last_time,
                    "persisted validated ledger is below last_validation.dat watermark; observing until synced past watermark"
                );
            } else {
                info!(
                    last_seq,
                    last_time, "seeded anti-double-sign watermark from last_validation.dat"
                );
            }
        }
        if proposing {
            engine.set_fee_vote(
                Some(cfg.fees.base_drops),
                Some(cfg.fees.reserve_base_drops),
                Some(cfg.fees.reserve_increment_drops),
            );
        }
        let open_view = if let Some(header) = &lcl_header {
            engine
                .validation_tracker_mut()
                .set_negative_unl(ledger_mgr.negative_unl_for(header)?);
            ledger_mgr.new_open_view()?
        } else {
            // Never used for transactions or advertised while the checkpoint is pending.
            OpenView::genesis(ledger_mgr.rules(), ledger_mgr.fees(), false)
        };

        let (cmd_tx, cmd_rx) = mpsc::channel(if is_subsecond { 1_024 } else { 256 });
        let (admin_cmd_tx, admin_cmd_rx) = mpsc::channel(64);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (telemetry_tx, telemetry_rx) = watch::channel(None);
        let ws_streams = WsBroadcastChannels::new_for_mode(is_subsecond);
        // Dedicated off-loop worker for decoding & broadcasting validated ledger transactions
        // to WebSocket subscribers so consensus never stalls under high-TPS load.
        let (ws_tx_work_tx, ws_tx_work_rx) = mpsc::channel::<WsTxWorkItem>(8);
        let ws_tx_pending_gap = Arc::new(AtomicU64::new(0));
        tokio::spawn(run_ws_tx_worker(
            ws_tx_work_rx,
            ws_streams.clone(),
            Arc::clone(&ws_tx_pending_gap),
        ));
        let (ws_proposed_tx_work_tx, ws_proposed_tx_work_rx) =
            mpsc::channel::<WsProposedTxWorkItem>(if is_subsecond { 1_024 } else { 256 });
        tokio::spawn(run_ws_proposed_tx_worker(
            ws_proposed_tx_work_rx,
            ws_streams.clone(),
        ));
        let (validated_tip_tx, validated_tip_rx) = watch::channel(build_published_tip(&ledger_mgr));
        let rpc_metrics = Arc::new(RpcRuntimeMetrics::default());
        let recent_tx_cache = Arc::new(crate::rpc::history::RecentTxCache::default());

        let mut handle = ValidatorHandle::new(
            cmd_tx,
            admin_cmd_tx,
            shutdown_tx.clone(),
            telemetry_rx,
            ws_streams.clone(),
            validated_tip_rx,
            Arc::clone(&rpc_metrics),
            Arc::clone(&recent_tx_cache),
            local_peer_addr,
            cfg.node_public_key,
            validator_keys.map(|(pk, _)| pk),
        );

        let rpc_task = if let Some(rpc_bind) = cfg.rpc_addr {
            let (bound_rpc, task) = spawn_rpc_server(
                rpc_bind,
                &cfg.rpc_admin,
                handle.clone(),
                shutdown_rx.clone(),
            )
            .await?;
            handle.set_rpc_addr(bound_rpc);
            Some(task)
        } else {
            None
        };

        for skipped in &cfg.skipped_tls_ports {
            warn!(
                port = %skipped,
                "skipping plaintext listener for TLS-configured port section (terminate TLS at a reverse proxy or use plain http/ws)"
            );
        }

        let ws_task = if let Some(ws_bind) = cfg.ws_addr.filter(|&a| cfg.rpc_addr != Some(a)) {
            let (bound_ws, task) =
                spawn_rpc_server(ws_bind, &cfg.ws_admin, handle.clone(), shutdown_rx.clone())
                    .await?;
            info!(ws_addr = %bound_ws, "dedicated WebSocket listener started");
            Some(task)
        } else {
            None
        };

        let (discovery_tx, discovery_rx) = mpsc::channel(128);
        let connector_task = if !cfg.standalone {
            let mut targets = cfg.ips_fixed.clone();
            if !cfg.peer_private {
                for addr in &cfg.ips {
                    if !targets.contains(addr) {
                        targets.push(*addr);
                    }
                }
            }
            let max_outbound = if cfg.peer_private {
                cfg.ips_fixed.len()
            } else {
                cfg.peers_max_inbound
                    .map(|inb| cfg.peers_max.saturating_sub(inb))
                    .unwrap_or_else(|| (cfg.peers_max * 3 / 4).max(16))
            };
            Some(tokio::spawn(run_peer_connector(
                overlay.clone(),
                targets,
                local_peer_addr,
                max_outbound,
                !cfg.peer_private,
                discovery_rx,
                shutdown_rx.clone(),
            )))
        } else {
            None
        };

        let mut validator_list =
            ValidatorList::new(cfg.validator_list.as_ref().map(|(_, key)| *key));
        if let Some(raw) = cfg
            .validator_keys
            .as_ref()
            .and_then(|k| k.manifest.as_deref())
        {
            validator_list.ingest_own_manifest(raw);
            let keys = validator_list.keys(&trusted_unl, 0);
            engine.set_validator_signers(&keys);
        }
        let mut tx_queue =
            TxQueue::with_config_and_mode(cfg.standalone, &cfg.transaction_queue, is_subsecond);
        if let Some(tx_map) = ledger_mgr.get_resident_tx_map(&lcl_hash) {
            let (count, levels) = closed_ledger_fee_levels(&tx_map, &open_view);
            tx_queue.update_from_closed_ledger(count, levels);
        }
        let (store_tx, store_work_rx) =
            std::sync::mpsc::sync_channel::<(Hash256, u32, PreparedLedgerStore)>(8);
        let (store_done_tx, store_rx) = mpsc::channel::<(
            StoreJobKind,
            Hash256,
            u32,
            Result<PersistedLedger, ValidatorError>,
        )>(8);
        let store_thread = std::thread::Builder::new()
            .name("ledger-writer".to_owned())
            .spawn(move || {
                while let Ok((hash, seq, job)) = store_work_rx.recv() {
                    let kind = job.kind;
                    let result = job.persist();
                    // Drain every queued job until `store_tx` is dropped on shutdown, even
                    // if `store_rx` has already been closed.
                    let _ = store_done_tx.blocking_send((kind, hash, seq, result));
                }
            })
            .expect("spawn ledger-writer thread");

        let (compact_tx, compact_rx) =
            mpsc::channel::<Result<Option<xrpl_bonneville::CompactStats>, ValidatorError>>(1);
        let (close_tx, close_rx) = mpsc::channel::<CompletedLedgerClose>(4);

        let decider = DeciderPlugin::new(cfg.node_db.path.as_deref());
        let seen_txs_cap = if is_subsecond {
            ledger_mgr.set_verified_sig_cache_cap(SUBSECOND_MAX_SEEN_CACHE);
            SUBSECOND_MAX_SEEN_CACHE
        } else {
            MAX_SEEN_CACHE
        };
        let (consensus_q_bytes, ledger_data_q_bytes, bulk_q_bytes) = if is_subsecond {
            (
                SUBSECOND_MAX_CONSENSUS_OVERLAY_QUEUE_BYTES,
                SUBSECOND_MAX_LEDGER_DATA_OVERLAY_QUEUE_BYTES,
                SUBSECOND_MAX_BULK_OVERLAY_QUEUE_BYTES,
            )
        } else {
            (
                MAX_CONSENSUS_OVERLAY_QUEUE_BYTES,
                MAX_LEDGER_DATA_OVERLAY_QUEUE_BYTES,
                MAX_BULK_OVERLAY_QUEUE_BYTES,
            )
        };
        let compaction_check_interval =
            next_compaction_check_interval(cfg.resolved_node_db_path.to_string_lossy().as_bytes());
        let init_parms = cfg.effective_consensus_parms();
        let init_open_floor = init_parms
            .ledger_idle_interval_ms
            .min(init_parms.ledger_min_close_ms);
        let effective_tx_cutover_ms = compute_adaptive_tx_cutover_ms(
            init_parms.tx_cutover_before_close_ms,
            init_open_floor,
            &[],
        );
        let initial_validated_seq = ledger_mgr.validated().0;
        let state = NodeRuntime {
            tx_queue,
            cfg,
            validator_list,
            last_vl_collection: None,
            static_unl: trusted_unl,
            discovery_tx,
            bootstrap,
            proposing,
            boot_instant,
            ledger_mgr,
            engine,
            open_view,
            open_view_epoch: 0,
            open_view_snapshot_cache: None,
            sync: SyncEngine::new(),
            store_tx: Some(store_tx),
            store_rx,
            validated_tip_slot: {
                let slot: ValidatedTipSlot = Arc::new((
                    std::sync::Mutex::new((None, false)),
                    std::sync::Condvar::new(),
                ));
                let bg = Arc::clone(&slot);
                let _ = std::thread::Builder::new()
                    .name("challenger-tip-io".to_owned())
                    .spawn(move || loop {
                        let next = {
                            let mut guard = bg.0.lock().unwrap_or_else(|e| e.into_inner());
                            while guard.0.is_none() && !guard.1 {
                                guard = bg.1.wait(guard).unwrap_or_else(|e| e.into_inner());
                            }
                            match guard.0.take() {
                                Some(item) => Some(item),
                                None if guard.1 => None,
                                None => continue,
                            }
                        };
                        let Some((path, seq, hash)) = next else {
                            break;
                        };
                        if let Err(e) = crate::ledger_store::write_validated_tip(&path, seq, hash) {
                            warn!(error = %e, seq, "off-loop validated.dat write failed");
                        }
                    });
                slot
            },
            store_thread: Some(store_thread),
            pending_store_queue: VecDeque::new(),
            pending_store_hashes: HashMap::new(),
            compact_tx,
            compact_rx,
            close_tx: Some(close_tx),
            close_rx,
            close_in_flight: false,
            last_compaction_check: Instant::now(),
            compaction_check_interval,
            compaction_in_flight: false,
            effective_tx_cutover_ms,
            pending_tx_cutover_ms: effective_tx_cutover_ms,
            last_cutover_refresh: Instant::now(),
            open_round_local_rpc_admitted_bytes: 0,
            paced_deferred_txs_bytes: 0,
            overlay,
            overlay_rx,
            consensus_overlay_queue: BoundedEventQueue::new(
                MAX_CONSENSUS_OVERLAY_QUEUE,
                consensus_q_bytes,
            ),
            ledger_data_overlay_queue: BoundedEventQueue::new(
                MAX_LEDGER_DATA_OVERLAY_QUEUE,
                ledger_data_q_bytes,
            ),
            bulk_overlay_queue: BoundedEventQueue::new(MAX_BULK_OVERLAY_QUEUE, bulk_q_bytes),
            verified_tx_requeue: VecDeque::new(),
            verified_tx_requeue_bytes: 0,
            pending_submit_batches: VecDeque::new(),
            get_ledger_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_GET_LEDGER_READS)),
            cmd_rx,
            admin_cmd_rx,
            shutdown_rx,
            telemetry_tx,
            ws_streams,
            ws_tx_work_tx: Some(ws_tx_work_tx),
            ws_proposed_tx_work_tx: Some(ws_proposed_tx_work_tx),
            ws_tx_pending_gap,
            ws_tx_gen: AtomicU64::new(0),
            last_ws_streamed_validated_seq: initial_validated_seq,
            last_broadcast_phase_str: "open",
            last_broadcast_server_state: "",
            validated_tip_tx,
            tip_snapshot_retry_needed: AtomicBool::new(false),
            rpc_metrics,
            last_telemetry_publish: Instant::now()
                .checked_sub(Duration::from_secs(10))
                .unwrap_or_else(Instant::now),
            last_endpoints_gossip: Instant::now(),
            open_started: Instant::now(),
            establish_started: None,
            deferred_txs: BTreeMap::new(),
            deferred_txs_bytes: 0,
            deferred_slots: HashMap::new(),
            held_txs: BTreeMap::new(),
            held_txs_bytes: 0,
            held_tx_accounts: HashMap::new(),
            held_per_account: HashMap::new(),
            peer_bad_tx_strikes: HashMap::new(),
            tel_can_not_queue_dedup: HashMap::new(),
            seen_txs: RotatingSet::new(seen_txs_cap),
            rebroadcasted_txs: RotatingSet::new(seen_txs_cap),
            deferred_rebroadcast_budget: (0, 0),
            last_open_view_seq: None,
            lcl_advance_epoch: 0,
            seen_proposals: RotatingSet::new(MAX_SEEN_CACHE),
            relayed_proposals: RotatingSet::new(MAX_SEEN_CACHE),
            seen_validations: RotatingSet::new(MAX_SEEN_CACHE),
            last_self_validation: None,
            validation_race: ValidationRaceTracker::default(),
            overlay_rx_counts: seeded_overlay_counters(),
            overlay_tx_counts: seeded_overlay_counters(),
            event_loop_max_stall_ms: 0,
            compaction_window_max_stall_ms: 0,
            compaction_consecutive_deferrals: 0,
            event_loop_stalls: BTreeMap::new(),
            last_close_ledger_ms: 0,
            wrong_ledger_switches_total: 0,
            recent_tx_cache,
            decider,
        };

        let node_task = tokio::spawn(state.run());
        info!(
            peer_addr = %local_peer_addr,
            rpc_addr = ?handle.rpc_addr(),
            pubkey = %handle.node_public_key(),
            "xrpl-validator started"
        );

        Ok(RunningValidator {
            handle,
            node_task,
            connector_task,
            rpc_task,
            ws_task,
        })
    }
}

/// Validated-tip handoff to the background thread: a mutex-guarded `(tip, flag)` pair plus its condvar.
type ValidatedTipSlot = Arc<(
    std::sync::Mutex<(Option<(std::path::PathBuf, u32, Hash256)>, bool)>,
    std::sync::Condvar,
)>;

/// Result of an off-loop `CloseLedgerJob::execute` sent back to `NodeRuntime`.
struct CompletedLedgerClose {
    started: Instant,
    req: Option<CloseLedgerRequest>,
    result: Result<ExecutedLedgerClose, ConsensusError>,
}

/// In-progress chunked RPC `submit_batch` request resumed across event-loop turns
/// (at most [`TX_BATCH_SLICE_CAP`] transactions per turn).
pub(crate) struct PendingSubmitBatch {
    pub(crate) total: usize,
    pub(crate) remaining:
        VecDeque<Result<crate::rpc::handlers::PreverifiedSubmit, crate::error::RpcError>>,
    pub(crate) results: Vec<serde_json::Value>,
    pub(crate) accepted_count: usize,
    pub(crate) applied_count: usize,
    pub(crate) reply:
        tokio::sync::oneshot::Sender<Result<serde_json::Value, crate::error::RpcError>>,
}

/// Conservative heap-byte estimate for queued [`OverlayEvent`] payloads.
fn estimate_overlay_event_bytes(event: &OverlayEvent) -> usize {
    let OverlayEvent::Message { message, .. } = event else {
        return 0;
    };
    match message {
        PeerMessage::Hello(b) => b.len(),
        PeerMessage::Endpoints(e) => e.endpoints_v2.len().saturating_mul(64),
        PeerMessage::Cluster(c) => {
            c.cluster_nodes.len().saturating_mul(128) + c.load_sources.len().saturating_mul(64)
        }
        PeerMessage::GetLedger(g) => g.node_ids.len().saturating_mul(40),
        PeerMessage::HaveTransactions(h) => h.hashes.len().saturating_mul(32),
        PeerMessage::HaveShortTxs(h) => h.short_ids.len().saturating_mul(8),
        PeerMessage::GetShortTxs(g) => g.short_ids.len().saturating_mul(8),
        PeerMessage::ProposeSet(p) => {
            p.node_pub_key.len()
                + p.signature.len()
                + p.added_transactions.len().saturating_mul(32)
                + p.removed_transactions.len().saturating_mul(32)
                + 64
        }
        PeerMessage::Transaction(tx) => tx.raw_transaction.len(),
        PeerMessage::Transactions(batch) => batch
            .transactions
            .iter()
            .map(|t| t.raw_transaction.len().saturating_add(32))
            .sum(),
        PeerMessage::LedgerData(ld) => ld
            .nodes
            .iter()
            .map(|n| n.nodedata.len().saturating_add(48))
            .sum(),
        PeerMessage::Validation(v) => v.validation.len(),
        PeerMessage::Manifests(m) => m
            .list
            .iter()
            .map(|b| b.stobject.len().saturating_add(16))
            .sum(),
        PeerMessage::ValidatorListCollection(v) => {
            v.manifest.len()
                + v.blobs
                    .iter()
                    .map(|b| {
                        b.manifest
                            .as_deref()
                            .map_or(0, <[u8]>::len)
                            .saturating_add(b.blob.len())
                            .saturating_add(32)
                    })
                    .sum::<usize>()
        }
        PeerMessage::GetObjectByHash(g) => g
            .objects
            .iter()
            .map(|o| o.data.as_deref().map_or(0, <[u8]>::len).saturating_add(96))
            .sum(),
        PeerMessage::ProofPathResponse(p) => {
            p.ledger_header.as_deref().map_or(0, <[u8]>::len)
                + p.path
                    .iter()
                    .map(|n| n.len().saturating_add(24))
                    .sum::<usize>()
        }
        PeerMessage::ReplayDeltaResponse(r) => {
            r.ledger_header.as_ref().map_or(0, Vec::len)
                + r.transactions
                    .iter()
                    .map(|t| t.len().saturating_add(24))
                    .sum::<usize>()
        }
        PeerMessage::Unknown { payload, .. } => payload.len(),
        _ => 256,
    }
}

struct BoundedEventQueue {
    items: VecDeque<(OverlayEvent, usize)>,
    queued_bytes: usize,
    max_items: usize,
    max_bytes: usize,
}

impl BoundedEventQueue {
    fn new(max_items: usize, max_bytes: usize) -> Self {
        Self {
            items: VecDeque::new(),
            queued_bytes: 0,
            max_items,
            max_bytes,
        }
    }

    fn push_back(&mut self, ev: OverlayEvent) -> bool {
        self.try_push_back(ev).is_ok()
    }

    #[allow(clippy::result_large_err)]
    fn try_push_back(&mut self, ev: OverlayEvent) -> Result<(), OverlayEvent> {
        let bytes = estimate_overlay_event_bytes(&ev);
        if self.items.len() >= self.max_items
            || self.queued_bytes.saturating_add(bytes) > self.max_bytes
        {
            return Err(ev);
        }
        self.queued_bytes = self.queued_bytes.saturating_add(bytes);
        self.items.push_back((ev, bytes));
        Ok(())
    }

    fn push_front(&mut self, ev: OverlayEvent) {
        let bytes = estimate_overlay_event_bytes(&ev);
        self.queued_bytes = self.queued_bytes.saturating_add(bytes);
        self.items.push_front((ev, bytes));
    }

    fn pop_front(&mut self) -> Option<OverlayEvent> {
        let (ev, bytes) = self.items.pop_front()?;
        self.queued_bytes = self.queued_bytes.saturating_sub(bytes);
        Some(ev)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.items.len()
    }

    #[cfg(test)]
    fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }
}

pub(crate) struct CachedOpenViewSnapshot {
    pub(crate) key: (u64, u32, usize, u64),
    pub(crate) ledger_seq: u32,
    pub(crate) captured_at: Instant,
    pub(crate) view: Arc<xrpl_tx_engine::OpenView>,
}

pub(crate) struct NodeRuntime {
    pub(crate) cfg: ValidatorConfig,
    pub(crate) validator_list: ValidatorList,
    last_vl_collection: Option<xrpl_overlay::TMValidatorListCollection>,
    static_unl: Vec<NodePublicKey>,
    discovery_tx: mpsc::Sender<SocketAddr>,
    pub(crate) bootstrap: Option<Hash256>,
    proposing: bool,
    pub(crate) boot_instant: Instant,
    pub(crate) ledger_mgr: LedgerManager,
    pub(crate) engine: ConsensusEngine,
    pub(crate) open_view: OpenView,
    pub(crate) open_view_epoch: u64,
    pub(crate) open_view_snapshot_cache: Option<CachedOpenViewSnapshot>,
    sync: SyncEngine,
    store_tx: Option<std::sync::mpsc::SyncSender<(Hash256, u32, PreparedLedgerStore)>>,
    store_rx: mpsc::Receiver<(
        StoreJobKind,
        Hash256,
        u32,
        Result<PersistedLedger, ValidatorError>,
    )>,
    validated_tip_slot: ValidatedTipSlot,
    store_thread: Option<std::thread::JoinHandle<()>>,
    pending_store_queue: VecDeque<(Hash256, u32, PreparedLedgerStore)>,
    pending_store_hashes: HashMap<Hash256, u32>,
    compact_tx: mpsc::Sender<Result<Option<xrpl_bonneville::CompactStats>, ValidatorError>>,
    compact_rx: mpsc::Receiver<Result<Option<xrpl_bonneville::CompactStats>, ValidatorError>>,
    close_tx: Option<mpsc::Sender<CompletedLedgerClose>>,
    close_rx: mpsc::Receiver<CompletedLedgerClose>,
    close_in_flight: bool,
    last_compaction_check: Instant,
    compaction_check_interval: Duration,
    compaction_in_flight: bool,
    effective_tx_cutover_ms: u64,
    pending_tx_cutover_ms: u64,
    last_cutover_refresh: Instant,
    open_round_local_rpc_admitted_bytes: usize,
    paced_deferred_txs_bytes: usize,
    pub(crate) overlay: OverlayHandle,
    overlay_rx: OverlayEventReceiver,
    consensus_overlay_queue: BoundedEventQueue,
    ledger_data_overlay_queue: BoundedEventQueue,
    bulk_overlay_queue: BoundedEventQueue,
    pub(crate) verified_tx_requeue: VecDeque<VerifiedRequeuedTx>,
    pub(crate) verified_tx_requeue_bytes: usize,
    pub(crate) pending_submit_batches: VecDeque<PendingSubmitBatch>,
    get_ledger_semaphore: Arc<Semaphore>,
    cmd_rx: mpsc::Receiver<QueuedCommand>,
    admin_cmd_rx: mpsc::Receiver<QueuedCommand>,
    shutdown_rx: watch::Receiver<bool>,
    telemetry_tx: watch::Sender<Option<Arc<CachedTelemetry>>>,
    ws_streams: WsBroadcastChannels,
    ws_tx_work_tx: Option<mpsc::Sender<WsTxWorkItem>>,
    ws_proposed_tx_work_tx: Option<mpsc::Sender<WsProposedTxWorkItem>>,
    ws_tx_pending_gap: Arc<AtomicU64>,
    ws_tx_gen: AtomicU64,
    last_ws_streamed_validated_seq: u32,
    last_broadcast_phase_str: &'static str,
    last_broadcast_server_state: &'static str,
    validated_tip_tx: watch::Sender<Arc<PublishedTip>>,
    tip_snapshot_retry_needed: AtomicBool,
    rpc_metrics: Arc<RpcRuntimeMetrics>,
    last_telemetry_publish: Instant,
    last_endpoints_gossip: Instant,
    open_started: Instant,
    establish_started: Option<Instant>,
    pub(crate) deferred_txs: BTreeMap<Hash256, DeferredTxEntry>,
    pub(crate) deferred_txs_bytes: usize,
    deferred_slots: HashMap<(AccountId, SeqProxy), usize>,
    pub(crate) held_txs: BTreeMap<Hash256, (Vec<u8>, u8)>,
    pub(crate) held_txs_bytes: usize,
    held_tx_accounts: HashMap<Hash256, AccountId>,
    held_per_account: HashMap<AccountId, usize>,
    peer_bad_tx_strikes: HashMap<PeerId, (Instant, u32)>,
    pub(crate) tel_can_not_queue_dedup: HashMap<Hash256, Instant>,
    pub(crate) tx_queue: TxQueue,
    pub(crate) seen_txs: RotatingSet<Hash256>,
    rebroadcasted_txs: RotatingSet<Hash256>,
    deferred_rebroadcast_budget: (u32, usize),
    last_open_view_seq: Option<u32>,
    lcl_advance_epoch: u32,
    seen_proposals: RotatingSet<Hash256>,
    relayed_proposals: RotatingSet<Hash256>,
    seen_validations: RotatingSet<Hash256>,
    last_self_validation: Option<SignedValidation>,
    validation_race: ValidationRaceTracker,
    overlay_rx_counts: BTreeMap<String, u64>,
    overlay_tx_counts: BTreeMap<String, u64>,
    event_loop_max_stall_ms: u64,
    compaction_window_max_stall_ms: u64,
    compaction_consecutive_deferrals: u8,
    event_loop_stalls: BTreeMap<String, u64>,
    last_close_ledger_ms: u64,
    wrong_ledger_switches_total: u64,
    pub(crate) recent_tx_cache: Arc<crate::rpc::history::RecentTxCache>,
    decider: DeciderPlugin,
}

/// Fixed-duration strike window and threshold for disconnecting peers flooding invalid/bad-signature txs.
const BAD_TX_STRIKE_WINDOW: Duration = Duration::from_secs(60);
const BAD_TX_DISCONNECT_THRESHOLD: u32 = 32;
/// Periodic `mtENDPOINTS` v2 self/peer gossip interval (matches `rippled` PeerFinder).
const ENDPOINTS_GOSSIP_INTERVAL_S: u64 = 60;
/// Periodic check interval for automatic background Bonneville segment compaction.
const BONNEVILLE_COMPACTION_CHECK_INTERVAL_S: u64 = 300;
/// Maximum random/per-node jitter (seconds) added to Bonneville compaction checks so
/// simultaneously-booted validators do not run compaction checkpoints in lockstep.
const BONNEVILLE_COMPACTION_JITTER_MAX_S: u64 = 120;
/// Refresh interval for adaptive RTT-aware `tx_cutover_before_close_ms` tuning.
const ADAPTIVE_CUTOVER_REFRESH_INTERVAL_S: u64 = 2;
/// Minimum live open-ledger admission runway preserved when computing adaptive cutover (`45 ms`).
const ADAPTIVE_CUTOVER_MIN_OPEN_RUNWAY_MS: u64 = 45;
/// Upper bound applied to each smoothed peer RTT sample (ms) so a single delayed pong cannot
/// disproportionately skew the adaptive cutover calculation.
const ADAPTIVE_CUTOVER_MAX_RTT_SAMPLE_MS: u64 = 1_000;

/// Formats a verified [`SignedValidation`] into a `rippled`-compatible WebSocket
/// `validationReceived` JSON event string.
pub(crate) fn format_validation_received_json(
    val: &SignedValidation,
    master_key: Option<&NodePublicKey>,
    network_id: Option<u32>,
) -> String {
    let mut map = serde_json::Map::new();
    map.insert("type".to_owned(), serde_json::json!("validationReceived"));
    map.insert("flags".to_owned(), serde_json::json!(val.flags));
    map.insert("full".to_owned(), serde_json::json!(val.is_full));
    map.insert(
        "ledger_hash".to_owned(),
        serde_json::json!(hex::encode_upper(val.ledger_hash.0)),
    );
    map.insert(
        "ledger_index".to_owned(),
        serde_json::json!(val.ledger_seq.to_string()),
    );
    map.insert(
        "signing_time".to_owned(),
        serde_json::json!(val.signing_time),
    );
    map.insert(
        "validation_public_key".to_owned(),
        serde_json::json!(val.signer_pub_key.to_base58()),
    );
    // Match xrpld (NetworkOPs.cpp pubValidation): validationReceived always carries the node's
    // network id, 0 when unset (e.g. mainnet). This is the reporting field, distinct from the
    // transaction NetworkID common field (which is the one only required at id > 1024).
    map.insert(
        "network_id".to_owned(),
        serde_json::json!(network_id.unwrap_or(0)),
    );
    // Match xrpld: carry the raw serialized validation as upper-hex `data`.
    map.insert(
        "data".to_owned(),
        serde_json::json!(hex::encode_upper(val.to_bytes())),
    );
    // Match xrpld: full validations carry the ledger close time (optional `sfCloseTime`);
    // emit `close_time` when the field is present, as a number.
    if let Some(ct) = val.stobject.get_u32(&xrpl_codec::sf::CLOSE_TIME) {
        map.insert("close_time".to_owned(), serde_json::json!(ct));
    }
    if let Some(mk) = master_key {
        map.insert("master_key".to_owned(), serde_json::json!(mk.to_base58()));
    }
    if let Some(sig) = val.stobject.get_vl(&xrpl_codec::sf::SIGNATURE) {
        map.insert(
            "signature".to_owned(),
            serde_json::json!(hex::encode_upper(sig)),
        );
    }
    if val.cookie != 0 {
        map.insert(
            "cookie".to_owned(),
            serde_json::json!(val.cookie.to_string()),
        );
    }
    if let Some(vh) = val.validated_hash {
        map.insert(
            "validated_hash".to_owned(),
            serde_json::json!(hex::encode_upper(vh.0)),
        );
    }
    if let Some(fee) = val
        .stobject
        .get_amount(&xrpl_codec::sf::BASE_FEE_DROPS)
        .and_then(|a| match a {
            xrpl_codec::STAmount::Xrp {
                drops,
                negative: false,
            } => Some(drops),
            _ => None,
        })
        .or_else(|| val.stobject.get_u64(&xrpl_codec::sf::BASE_FEE))
    {
        map.insert("base_fee".to_owned(), serde_json::json!(fee));
    }
    if let Some(rb) = val
        .stobject
        .get_amount(&xrpl_codec::sf::RESERVE_BASE_DROPS)
        .and_then(|a| match a {
            xrpl_codec::STAmount::Xrp {
                drops,
                negative: false,
            } => Some(drops),
            _ => None,
        })
        .or_else(|| {
            val.stobject
                .get_u32(&xrpl_codec::sf::RESERVE_BASE)
                .map(u64::from)
        })
    {
        map.insert("reserve_base".to_owned(), serde_json::json!(rb));
    }
    if let Some(ri) = val
        .stobject
        .get_amount(&xrpl_codec::sf::RESERVE_INCREMENT_DROPS)
        .and_then(|a| match a {
            xrpl_codec::STAmount::Xrp {
                drops,
                negative: false,
            } => Some(drops),
            _ => None,
        })
        .or_else(|| {
            val.stobject
                .get_u32(&xrpl_codec::sf::RESERVE_INCREMENT)
                .map(u64::from)
        })
    {
        map.insert("reserve_inc".to_owned(), serde_json::json!(ri));
    }
    if let Some(lf) = val.stobject.get_u32(&xrpl_codec::sf::LOAD_FEE) {
        map.insert("load_fee".to_owned(), serde_json::json!(lf));
    }
    if let Some(sv) = val.stobject.get_u64(&xrpl_codec::sf::SERVER_VERSION) {
        map.insert(
            "server_version".to_owned(),
            serde_json::json!(sv.to_string()),
        );
    }
    serde_json::Value::Object(map).to_string()
}

/// Extracts touched directional `(TakerGets, TakerPays)` currency pairs from a transaction's
/// `AffectedNodes` Offer entries so `books` WebSocket subscribers filter in O(k) without JSON
/// scanning. Matches `rpc.rs` `subscribe` `books` parsing (`(taker_gets, taker_pays)`) and
/// `offer.rs` / `book_offers` (`Keylet::book(&taker_pays, &taker_gets, domain)`).
/// Reverse-direction matching is handled by `both: true` on subscribe.
fn extract_tx_books(
    _tx_obj: &xrpl_codec::STObject,
    meta_obj: &xrpl_codec::STObject,
) -> Arc<[(xrpl_codec::Issue, xrpl_codec::Issue)]> {
    let mut pairs: Vec<(xrpl_codec::Issue, xrpl_codec::Issue)> = Vec::new();
    let mut push_pair = |gets: xrpl_codec::STAmount, pays: xrpl_codec::STAmount| {
        let sub_gets = gets.issue();
        let sub_pays = pays.issue();
        if !pairs.contains(&(sub_gets, sub_pays)) {
            pairs.push((sub_gets, sub_pays));
        }
    };
    if let Some(nodes) = meta_obj.get_array(&xrpl_codec::sf::AFFECTED_NODES) {
        for (entry_field, node) in nodes.iter() {
            if *entry_field != xrpl_codec::sf::CREATED_NODE
                && *entry_field != xrpl_codec::sf::MODIFIED_NODE
                && *entry_field != xrpl_codec::sf::DELETED_NODE
            {
                continue;
            }
            if node.get_u16(&xrpl_codec::sf::LEDGER_ENTRY_TYPE)
                != Some(xrpl_codec::LedgerEntryType::Offer as u16)
            {
                continue;
            }
            for fields_sf in [&xrpl_codec::sf::NEW_FIELDS, &xrpl_codec::sf::FINAL_FIELDS] {
                if let Some(f) = node.get_object(fields_sf) {
                    if let (Some(g), Some(p)) = (
                        f.get_amount(&xrpl_codec::sf::TAKER_GETS),
                        f.get_amount(&xrpl_codec::sf::TAKER_PAYS),
                    ) {
                        push_pair(g, p);
                    }
                }
            }
        }
    }
    pairs.into()
}

/// Formats a verified raw manifest into a `rippled`-compatible `manifestReceived` WS event.
fn format_manifest_received_json(raw: &[u8]) -> Option<String> {
    let obj = xrpl_codec::deserialize(raw).ok()?;
    let mk = obj
        .get_vl(&xrpl_codec::sf::PUBLIC_KEY)
        .and_then(|b| NodePublicKey::from_slice(b).ok())?;
    let seq = obj.get_u32(&xrpl_codec::sf::SEQUENCE)?;
    let mut map = serde_json::Map::new();
    map.insert("type".to_owned(), serde_json::json!("manifestReceived"));
    map.insert("master_key".to_owned(), serde_json::json!(mk.to_base58()));
    map.insert("seq".to_owned(), serde_json::json!(seq));
    if let Some(ek) = obj
        .get_vl(&xrpl_codec::sf::SIGNING_PUB_KEY)
        .and_then(|b| NodePublicKey::from_slice(b).ok())
    {
        map.insert("signing_key".to_owned(), serde_json::json!(ek.to_base58()));
    }
    if let Some(dom) = obj.get_vl(&xrpl_codec::sf::DOMAIN) {
        if let Ok(s) = std::str::from_utf8(dom) {
            map.insert("domain".to_owned(), serde_json::json!(s));
        }
    }
    if let Some(msig) = obj.get_vl(&xrpl_codec::sf::MASTER_SIGNATURE) {
        map.insert(
            "master_signature".to_owned(),
            serde_json::json!(hex::encode_upper(msig)),
        );
    }
    if let Some(sig) = obj.get_vl(&xrpl_codec::sf::SIGNATURE) {
        map.insert(
            "signature".to_owned(),
            serde_json::json!(hex::encode_upper(sig)),
        );
    }
    Some(serde_json::Value::Object(map).to_string())
}

/// Off-loop worker helper: decodes, sorts by `TransactionIndex`, extracts affected accounts,
/// and broadcasts every validated transaction in a ledger to WebSocket subscribers.
/// Returns `true` if all transactions were published (or zero subscribers remained), or `false`
/// if the broadcast byte budget was exceeded and a `Gap` sentinel was emitted.
fn publish_validated_txs_blocking(
    ledger_hash: Hash256,
    ledger_seq: u32,
    tx_map: &xrpl_shamap::SHAMap,
    close_time: u32,
    network_id: u32,
    ws: &WsBroadcastChannels,
) -> bool {
    if ws.validated_tx_tx.receiver_count() == 0 {
        return true;
    }
    let ledger_hash_hex = hex::encode_upper(ledger_hash.0);
    let close_time_iso = crate::rpc::history::ripple_epoch_to_iso(close_time);
    let mut items: Vec<(u32, Hash256, xrpl_codec::STObject, xrpl_codec::STObject)> = Vec::new();
    for (tx_key, payload) in tx_map.iter() {
        let mut cursor = payload;
        let Ok(tx_bytes) = xrpl_codec::read_vl(&mut cursor) else {
            continue;
        };
        let Ok(meta_bytes) = xrpl_codec::read_vl(&mut cursor) else {
            continue;
        };
        let Ok(tx_obj) = xrpl_codec::deserialize(tx_bytes) else {
            continue;
        };
        let Ok(meta_obj) = xrpl_codec::deserialize(meta_bytes) else {
            continue;
        };
        let tx_index = meta_obj
            .get_u32(&xrpl_codec::sf::TRANSACTION_INDEX)
            .unwrap_or(0);
        items.push((tx_index, Hash256(*tx_key), tx_obj, meta_obj));
    }
    items.sort_by_key(|(idx, _, _, _)| *idx);
    for (tx_index, tx_hash, tx_obj, meta_obj) in items {
        if ws.validated_tx_tx.receiver_count() == 0 {
            break;
        }
        let mut acct_set = std::collections::HashSet::new();
        for acct in crate::rpc::history::tx::affected_accounts(&meta_obj) {
            acct_set.insert(acct);
        }
        if let Some(acct) = tx_obj.get_account(&xrpl_codec::sf::ACCOUNT) {
            acct_set.insert(acct);
        }
        if let Some(dest) = tx_obj.get_account(&xrpl_codec::sf::DESTINATION) {
            acct_set.insert(dest);
        }
        let accounts: Arc<[AccountId]> = acct_set.into_iter().collect::<Vec<_>>().into();
        let books = extract_tx_books(&tx_obj, &meta_obj);
        let Ok(mut tx_val) = xrpl_codec::stobject_to_json(&tx_obj) else {
            continue;
        };
        let Ok(meta_val) = xrpl_codec::stobject_to_json(&meta_obj) else {
            continue;
        };
        if let Some(obj) = tx_val.as_object_mut() {
            obj.insert(
                "hash".to_owned(),
                serde_json::Value::String(hex::encode_upper(tx_hash.0)),
            );
            // Match xrpld (transJson): validated transactions carry the ledger close time as
            // `date` (Ripple epoch seconds) inside the transaction object, beside the
            // top-level `close_time_iso` derived from the same close time.
            obj.insert("date".to_owned(), serde_json::json!(close_time));
        }
        let mut ev = serde_json::Map::new();
        ev.insert("type".to_owned(), serde_json::json!("transaction"));
        ev.insert("validated".to_owned(), serde_json::json!(true));
        ev.insert("status".to_owned(), serde_json::json!("closed"));
        if let Some(res) = meta_val
            .get("TransactionResult")
            .and_then(serde_json::Value::as_str)
        {
            ev.insert("engine_result".to_owned(), serde_json::json!(res));
            // Match xrpld: the validated-transaction stream also carries the numeric
            // result code and its human-readable message alongside the token.
            if let Some(ter) = TER::from_token(res) {
                ev.insert(
                    "engine_result_code".to_owned(),
                    serde_json::json!(ter.code()),
                );
                ev.insert(
                    "engine_result_message".to_owned(),
                    serde_json::json!(ter.human()),
                );
            }
        }
        ev.insert("ledger_index".to_owned(), serde_json::json!(ledger_seq));
        ev.insert(
            "ledger_hash".to_owned(),
            serde_json::json!(&ledger_hash_hex),
        );
        // Match xrpld: the validated-transaction stream carries the ledger close time as
        // ISO-8601 and the compact transaction id (CTID) encoding (ledger seq, transaction
        // index, network id). rippled omits the CTID when any component overflows its field.
        ev.insert(
            "close_time_iso".to_owned(),
            serde_json::json!(&close_time_iso),
        );
        // Match xrpld (transJson): the CTID network id is the transaction's own NetworkID
        // when present, otherwise the node's configured network id.
        let ctid_net = tx_obj.get_u32(&sf::NETWORK_ID).unwrap_or(network_id);
        if ledger_seq <= 0x0FFF_FFFF && tx_index <= 0xFFFF && ctid_net <= 0xFFFF {
            let ctid = (0xCu64 << 60)
                | (u64::from(ledger_seq) << 32)
                | (u64::from(tx_index) << 16)
                | u64::from(ctid_net);
            ev.insert("ctid".to_owned(), serde_json::json!(format!("{ctid:016X}")));
        }
        ev.insert("transaction".to_owned(), tx_val);
        ev.insert("meta".to_owned(), meta_val);
        if let Ok(text) = serde_json::to_string(&serde_json::Value::Object(ev)) {
            if !ws.send_validated_tx_budgeted(text, accounts, books) {
                return false;
            }
        }
    }
    true
}

fn next_compaction_check_interval(salt: &[u8]) -> Duration {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos() as u64);
    let mut mix = nanos ^ (u64::from(std::process::id()).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    for &b in salt {
        mix = mix.wrapping_mul(0x1000_0000_01B3) ^ u64::from(b);
    }
    let jitter_s = mix % BONNEVILLE_COMPACTION_JITTER_MAX_S;
    Duration::from_secs(BONNEVILLE_COMPACTION_CHECK_INTERVAL_S + jitter_s)
}

/// Computes the adaptive pre-close transaction cutover window from measured peer RTTs.
///
/// Uses the 80% BFT quorum RTT across `n` sampled remote peers (`n + 1` validators including
/// self): `quorum_peers = ceil(0.8 * (n + 1)) - 1`, selecting the `quorum_peers`-th fastest
/// peer so a single slow or adversarial peer in a 5-validator mesh (`n = 4`, index `2`) cannot
/// inflate the cutover.
///
/// The result is clamped to `[configured_cutover_ms.min(max_safe), max_safe]` where
/// `max_safe = open_floor_ms.saturating_sub(ADAPTIVE_CUTOVER_MIN_OPEN_RUNWAY_MS)`:
/// - Preserves at least `45 ms` of live open-ledger admission runway (or `0` cutover when
///   `open_floor_ms <= 45 ms`).
/// - Never drops below the operator's `configured_cutover_ms` floor (preventing low-RTT
///   peers from downgrading the safety margin), while scaling up automatically when WAN
///   quorum RTT increases.
/// - Returns `0` when `configured_cutover_ms == 0` (Mainnet default: cutover disabled).
pub(crate) fn compute_adaptive_tx_cutover_ms(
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
    // 80% quorum across (n + 1) validators requires ceil(0.8 * (n + 1)) - 1 remote peers.
    let quorum_remote =
        ((n.saturating_add(1).saturating_mul(4).saturating_add(4)) / 5).saturating_sub(1);
    let idx = quorum_remote.saturating_sub(1).min(n - 1);
    let quorum_rtt_ms = sorted[idx];
    let target = (quorum_rtt_ms / 2).saturating_add(15);
    target.clamp(min_floor, max_safe)
}
/// Minimum aggregate dead bytes across sealed segments required before triggering a
/// background compaction pass (which also writes a full checkpoint).
const BONNEVILLE_COMPACTION_MIN_RECLAIM_BYTES: u64 = 64 * 1024 * 1024;
/// Max concurrent off-loop `TMGetLedger` historical disk reads so peer floods cannot
/// exhaust blocking threads or stall consensus.
const MAX_CONCURRENT_GET_LEDGER_READS: usize = 64;
/// Max inbound overlay events drained and classified per event-loop turn.
const OVERLAY_CLASSIFY_DRAIN_CAP: usize = 256;
/// Max transactions processed from a single `TMTransactions` batch before yielding back
/// to the event loop so consensus proposals/validations can preempt bulk tx floods.
pub(crate) const TX_BATCH_SLICE_CAP: usize = 16;
/// Wall-clock budget for admitting verified transactions from a single `TMTransactions`
/// slice on Mainnet before yielding and requeuing the remainder.
pub(crate) const TX_BATCH_ADMIT_BUDGET_MAINNET: Duration = Duration::from_millis(80);
/// Wall-clock budget for admitting verified transactions from a single `TMTransactions`
/// slice in sub-second high-TPS mode before yielding and requeuing the remainder.
pub(crate) const TX_BATCH_ADMIT_BUDGET_SUBSECOND: Duration = Duration::from_millis(25);
/// Short-TTL negative dedup window for `telCAN_NOT_QUEUE*` rejections so peers cannot
/// replay identical rejected transactions in tight loops for free (scaled by mode).
pub(crate) const TEL_CAN_NOT_QUEUE_DEDUP_TTL: Duration = Duration::from_secs(2);
pub(crate) const TEL_CAN_NOT_QUEUE_DEDUP_TTL_SUBSECOND: Duration = Duration::from_millis(500);
/// Hard cap on tracked short-TTL `telCAN_NOT_QUEUE*` negative dedup entries.
pub(crate) const MAX_TEL_CAN_NOT_QUEUE_DEDUP_ENTRIES: usize = 4_096;
/// Maximum number of ledger sequence advancements a transaction may remain in `deferred_txs`
/// without being included in a validated ledger before expiring cleanly from the local open view.
const DEFERRED_TX_TTL_LEDGERS: u32 = 8;
/// Ledger-sequence age at which a surviving un-validated transaction becomes eligible for a
/// one-time rebroadcast to peers (recovers from transient peer handshakes or packet loss).
const DEFERRED_TX_REBROADCAST_AGE: u32 = 2;
/// Per-ledger cap on one-time `deferred_txs` rebroadcasts emitted by `sync_open_view_to_engine`.
const MAX_DEFERRED_REBROADCAST_PER_LEDGER: usize = 256;

#[derive(Debug, Clone)]
pub(crate) struct DeferredTxEntry {
    pub(crate) raw_tx: Vec<u8>,
    pub(crate) acct: AccountId,
    pub(crate) seq_proxy: SeqProxy,
    pub(crate) admitted_epoch: u32,
    pub(crate) rebroadcasted: bool,
    pub(crate) is_local_rpc: bool,
    pub(crate) needs_initial_broadcast: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PromotedTx {
    tx_id: Hash256,
    raw_tx: Vec<u8>,
    is_deferred_rebroadcast: bool,
}
/// Max wall-clock time spent replaying `deferred_txs` / `held_txs` / `tx_queue` inside
/// `sync_open_view_to_engine` so a burst of pending transactions never stalls consensus.
const OPEN_VIEW_REPLAY_BUDGET_MS: u64 = 20;
const SUBSECOND_OPEN_VIEW_REPLAY_BUDGET_MS: u64 = 60;

const LAST_VAL_FILENAME: &str = "last_validation.dat";
const LAST_VAL_MAGIC: [u8; 4] = *b"XLV1";

/// Loads persisted `(last_signed_seq, last_sign_time_s)` anti-double-sign watermark on boot.
fn load_last_signed_validation(db_dir: &std::path::Path) -> Option<(u32, u32)> {
    let bytes = std::fs::read(db_dir.join(LAST_VAL_FILENAME)).ok()?;
    if bytes.len() != 16 || bytes[0..4] != LAST_VAL_MAGIC {
        return None;
    }
    let checksum = sha512_half(&bytes[0..12]);
    if bytes[12..16] != checksum[0..4] {
        return None;
    }
    let seq = u32::from_be_bytes(bytes[4..8].try_into().ok()?);
    let sign_time = u32::from_be_bytes(bytes[8..12].try_into().ok()?);
    (seq > 0).then_some((seq, sign_time))
}

/// Atomically persists `(seq, sign_time_s)` with `fsync` BEFORE broadcasting our own validation
/// so a validator restart can never double-sign a sequence it already validated.
fn persist_last_signed_validation(
    db_dir: &std::path::Path,
    seq: u32,
    sign_time_s: u32,
) -> std::io::Result<()> {
    use std::io::Write;
    let mut buf = [0u8; 16];
    buf[0..4].copy_from_slice(&LAST_VAL_MAGIC);
    buf[4..8].copy_from_slice(&seq.to_be_bytes());
    buf[8..12].copy_from_slice(&sign_time_s.to_be_bytes());
    let checksum = sha512_half(&buf[0..12]);
    buf[12..16].copy_from_slice(&checksum[0..4]);

    let tmp = db_dir.join("last_validation.dat.tmp");
    let dst = db_dir.join(LAST_VAL_FILENAME);
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(&buf)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(tmp, dst)?;
    std::fs::File::open(db_dir)?.sync_all()?;
    Ok(())
}

const MAX_VL_COLLECTION_BLOBS: usize = 32;
const MAX_VL_COLLECTION_BYTES: usize = 1024 * 1024;

/// Converts a verified publisher VL JSON envelope (v1 or v2) into a P2P
/// `TMValidatorListCollection` frame for relaying to internal/shielded peers.
#[cfg(test)]
fn vl_json_to_collection(body: &[u8]) -> Option<xrpl_overlay::TMValidatorListCollection> {
    if body.len() > MAX_VL_COLLECTION_BYTES {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(body).ok()?;
    let version = val.get("version")?.as_u64()? as u32;
    let manifest = val.get("manifest")?.as_str()?.as_bytes().to_vec();
    let blobs = match version {
        1 => {
            let blob = val.get("blob")?.as_str()?.as_bytes().to_vec();
            let signature = val.get("signature")?.as_str()?.as_bytes().to_vec();
            vec![xrpl_overlay::ValidatorBlobInfo {
                manifest: None,
                blob,
                signature,
            }]
        }
        2 => {
            let arr = val.get("blobs_v2")?.as_array()?;
            if arr.is_empty() || arr.len() > MAX_VL_COLLECTION_BLOBS {
                return None;
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let blob = item.get("blob")?.as_str()?.as_bytes().to_vec();
                let signature = item.get("signature")?.as_str()?.as_bytes().to_vec();
                let local_manifest = item
                    .get("manifest")
                    .and_then(serde_json::Value::as_str)
                    .map(|s| s.as_bytes().to_vec());
                out.push(xrpl_overlay::ValidatorBlobInfo {
                    manifest: local_manifest,
                    blob,
                    signature,
                });
            }
            out
        }
        _ => return None,
    };
    Some(xrpl_overlay::TMValidatorListCollection {
        version: 2,
        manifest,
        blobs,
    })
}

/// Converts an inbound P2P `TMValidatorListCollection` into a JSON v2 envelope accepted
/// by `ValidatorList::ingest` (supporting both rippled base64/hex ASCII bytes and raw bytes).
fn vl_collection_to_json(collection: &xrpl_overlay::TMValidatorListCollection) -> Option<Vec<u8>> {
    if collection.blobs.is_empty() || collection.blobs.len() > MAX_VL_COLLECTION_BLOBS {
        return None;
    }
    let total_bytes: usize = collection.manifest.len().saturating_add(
        collection
            .blobs
            .iter()
            .map(|b| {
                b.manifest
                    .as_deref()
                    .map_or(0, <[u8]>::len)
                    .saturating_add(b.blob.len())
                    .saturating_add(b.signature.len())
            })
            .sum(),
    );
    if total_bytes > MAX_VL_COLLECTION_BYTES {
        return None;
    }
    let to_b64 = |bytes: &[u8]| -> String {
        if let Ok(s) = std::str::from_utf8(bytes) {
            let trimmed = s.trim();
            if !trimmed.is_empty() && xrpl_overlay::decode_base64(trimmed).is_ok() {
                return trimmed.to_owned();
            }
        }
        xrpl_overlay::encode_base64(bytes)
    };
    let to_hex = |bytes: &[u8]| -> String {
        if let Ok(s) = std::str::from_utf8(bytes) {
            let trimmed = s.trim();
            if !trimmed.is_empty()
                && trimmed.len().is_multiple_of(2)
                && hex::decode(trimmed).is_ok()
            {
                return trimmed.to_owned();
            }
        }
        hex::encode(bytes)
    };
    let blobs_v2: Vec<serde_json::Value> = collection
        .blobs
        .iter()
        .map(|b| {
            let mut obj = serde_json::json!({
                "blob": to_b64(&b.blob),
                "signature": to_hex(&b.signature),
            });
            if let Some(m) = b.manifest.as_deref() {
                obj["manifest"] = serde_json::Value::String(to_b64(m));
            }
            obj
        })
        .collect();
    let envelope = serde_json::json!({
        "version": 2,
        "manifest": to_b64(&collection.manifest),
        "blobs_v2": blobs_v2,
    });
    serde_json::to_vec(&envelope).ok()
}

fn is_consensus_priority_event(ev: &OverlayEvent) -> bool {
    match ev {
        OverlayEvent::PeerConnected(_) | OverlayEvent::PeerDisconnected { .. } => true,
        OverlayEvent::Message { message, .. } => matches!(
            message,
            PeerMessage::ProposeSet(_)
                | PeerMessage::Validation(_)
                | PeerMessage::HaveTransactionSet(_)
                | PeerMessage::StatusChange(_)
        ),
    }
}

impl NodeRuntime {
    fn classify_overlay_event(&mut self, ev: OverlayEvent) {
        if let OverlayEvent::Message {
            message: PeerMessage::Transaction(ref tx_msg),
            ..
        } = ev
        {
            if self.seen_txs.contains(&tx_msg.transaction_id()) {
                return;
            }
        }
        if is_consensus_priority_event(&ev) {
            if !self.consensus_overlay_queue.push_back(ev) {
                self.rpc_metrics
                    .overlay_bulk_dropped_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        } else if matches!(
            ev,
            OverlayEvent::Message {
                message: PeerMessage::LedgerData(_),
                ..
            }
        ) {
            if !self.ledger_data_overlay_queue.push_back(ev) {
                self.rpc_metrics
                    .overlay_bulk_dropped_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        } else if let Err(dropped) = self.bulk_overlay_queue.try_push_back(ev) {
            self.rpc_metrics
                .overlay_bulk_dropped_total
                .fetch_add(1, Ordering::Relaxed);
            match dropped {
                OverlayEvent::Message {
                    message: PeerMessage::Transaction(tx_msg),
                    ..
                } => {
                    let tx_id = tx_msg.transaction_id();
                    if !self.seen_txs.contains(&tx_id) {
                        self.overlay.unmark_tx_seen(tx_id.0);
                    }
                }
                OverlayEvent::Message {
                    message: PeerMessage::Transactions(batch),
                    ..
                } => {
                    for tx_msg in &batch.transactions {
                        let tx_id = tx_msg.transaction_id();
                        if !self.seen_txs.contains(&tx_id) {
                            self.overlay.unmark_tx_seen(tx_id.0);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn flush_store_queue(&mut self) {
        let mut disconnected = false;
        if let Some(tx) = self.store_tx.as_ref() {
            while let Some(item) = self.pending_store_queue.pop_front() {
                match tx.try_send(item) {
                    Ok(()) => {}
                    Err(std::sync::mpsc::TrySendError::Full(item)) => {
                        self.pending_store_queue.push_front(item);
                        break;
                    }
                    Err(std::sync::mpsc::TrySendError::Disconnected((hash, seq, _))) => {
                        warn!(
                            %hash,
                            seq,
                            "ledger-writer channel disconnected while flushing queue; preserving durability barrier"
                        );
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        if disconnected {
            self.store_tx = None;
            self.pending_store_queue.clear();
        }
    }

    fn drain_ready_overlay_events(&mut self) {
        for _ in 0..OVERLAY_CLASSIFY_DRAIN_CAP {
            match self.overlay_rx.try_recv() {
                Ok(ev) => self.classify_overlay_event(ev),
                Err(_) => break,
            }
        }
    }
    fn build_flag_pseudo_txs_for(&mut self, prev_header: &LedgerHeader) -> Vec<Vec<u8>> {
        if prev_header.ledger_seq == 0 || !xrpl_tx_engine::is_flag_ledger(prev_header.ledger_seq) {
            return Vec::new();
        }
        // Vote on the flag ledger's parent, not on other ledgers of the same sequence.
        let tracker = self.engine.validation_tracker();
        let quorum = tracker.quorum();
        let votes: Vec<Vec<Hash256>> = tracker
            .voting_validations(
                &Hash256(prev_header.parent_hash),
                prev_header.ledger_seq - 1,
            )
            .map(|val| {
                val.stobject
                    .get_vector256(&sf::AMENDMENTS)
                    .unwrap_or_default()
                    .to_vec()
            })
            .collect();
        if quorum == 0 || votes.len() < quorum {
            return Vec::new();
        }
        self.ledger_mgr
            .build_flag_amendment_pseudo_txs(prev_header, &votes)
            .unwrap_or_default()
    }

    fn update_negative_unl(&mut self, snapshot: &LedgerSnapshot) {
        match LedgerManager::negative_unl(snapshot) {
            Ok(disabled) => self
                .engine
                .validation_tracker_mut()
                .set_negative_unl(disabled),
            Err(e) => warn!(error = %e, "could not read ledger Negative UNL"),
        }
    }

    fn update_negative_unl_for(&mut self, header: &LedgerHeader) {
        match self.ledger_mgr.negative_unl_for(header) {
            Ok(disabled) => self
                .engine
                .validation_tracker_mut()
                .set_negative_unl(disabled),
            Err(e) => warn!(error = %e, "could not read ledger Negative UNL"),
        }
    }

    fn refresh_flag_pseudo_txs(&mut self) {
        if self.engine.phase() != ConsensusPhase::Open {
            return;
        }
        let prev_header = self.engine.prev_ledger().clone();
        let txs = self.build_flag_pseudo_txs_for(&prev_header);
        self.engine.set_open_pseudo_txs(txs);
    }

    pub(crate) fn now_s(&self) -> u32 {
        ripple_epoch_now_u32()
    }

    fn now_mono_ms(&self) -> u64 {
        u64::try_from(self.boot_instant.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn record_handler_elapsed(&mut self, handler: &str, started: Instant) {
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if elapsed_ms > self.event_loop_max_stall_ms {
            self.event_loop_max_stall_ms = elapsed_ms;
        }
        if elapsed_ms > self.compaction_window_max_stall_ms {
            self.compaction_window_max_stall_ms = elapsed_ms;
        }
        if elapsed_ms >= 50 {
            *self
                .event_loop_stalls
                .entry(handler.to_owned())
                .or_insert(0) += 1;
            if elapsed_ms >= 250 {
                warn!(handler, elapsed_ms, "event loop handler stall");
            }
        }
    }

    async fn run(mut self) -> Result<(), ValidatorError> {
        let (list_tx, mut list_rx) = mpsc::channel(1);
        let list_task = self
            .cfg
            .validator_list
            .as_ref()
            .filter(|_| !self.cfg.standalone)
            .map(|(url, _)| tokio::spawn(fetch_periodically(url.clone(), list_tx)));
        if list_task.is_some() || !self.static_unl.is_empty() {
            self.refresh_validator_list();
        }
        let tick_ms =
            (self.engine.parms().effective_establish_step_ms() / 2).clamp(5, CONSENSUS_TICK_MS);
        let tick_period = Duration::from_millis(tick_ms);
        let mut next_tick = tokio::time::Instant::now();
        let mut consensus_burst: usize = 0;
        let mut ledger_data_burst: usize = 0;
        let mut bulk_burst: usize = 0;
        loop {
            if *self.shutdown_rx.borrow() {
                break;
            }
            let now = tokio::time::Instant::now();
            // 1. Consensus timer tick always runs first. Skip missed ticks.
            //    Do not reset overlay burst counters here so shorter sub-second ticks
            //    cannot weaken event-loop fairness before returning to `tokio::select!`.
            if now >= next_tick {
                next_tick = now + tick_period;
                let started = Instant::now();
                self.on_tick().await;
                self.record_handler_elapsed("tick", started);
            }
            // 1b. Commit any finished off-loop ledger close, persistence, and compaction
            //     completions before draining overlay bursts or `pending_submit_batches` so
            //     sub-second traffic can never starve durability or compaction callbacks.
            self.drain_internal_completions().await;
            // 2. Classify ready inbound overlay events in strict priority order:
            //    consensus > LedgerData (TxSet/sync replies) > bulk (transactions, GetLedger),
            //    while capping burst work before returning to `tokio::select!`.
            self.drain_ready_overlay_events();
            if consensus_burst < MAX_CONSENSUS_OVERLAY_BURST {
                if let Some(ev) = self.consensus_overlay_queue.pop_front() {
                    consensus_burst += 1;
                    ledger_data_burst = 0;
                    bulk_burst = 0;
                    let started = Instant::now();
                    self.handle_overlay_event(ev).await;
                    self.record_handler_elapsed("overlay_consensus", started);
                    continue;
                }
            }
            if ledger_data_burst < MAX_LEDGER_DATA_OVERLAY_BURST {
                if let Some(ev) = self.ledger_data_overlay_queue.pop_front() {
                    ledger_data_burst += 1;
                    bulk_burst = 0;
                    let started = Instant::now();
                    self.handle_overlay_event(ev).await;
                    self.record_handler_elapsed("overlay_ledger_data", started);
                    continue;
                }
            }
            if bulk_burst < MAX_BULK_OVERLAY_BURST {
                if self.bootstrap.is_none() && !self.verified_tx_requeue.is_empty() {
                    bulk_burst += 1;
                    let started = Instant::now();
                    let budget = self.tx_batch_admit_budget();
                    let _ = self.drain_verified_tx_requeue_with_budget(budget).await;
                    self.record_handler_elapsed("overlay_bulk_verified_requeue", started);
                    continue;
                }
                if let Some(ev) = self.bulk_overlay_queue.pop_front() {
                    bulk_burst += 1;
                    let started = Instant::now();
                    self.handle_overlay_event(ev).await;
                    self.record_handler_elapsed("overlay_bulk", started);
                    continue;
                }
            }
            if let Some(batch) = self.pending_submit_batches.pop_front() {
                consensus_burst = 0;
                ledger_data_burst = 0;
                bulk_burst = 0;
                let started = Instant::now();
                self.step_submit_batch(batch).await;
                self.record_handler_elapsed("rpc_submit_batch", started);
                continue;
            }
            consensus_burst = 0;
            ledger_data_burst = 0;
            bulk_burst = 0;
            // 3. Wait for the next event in strict priority order (consensus/timer >
            //    off-loop store/compaction completions > overlay > fetch > validator list > RPC).
            //    Internal completions (`store_rx`, `compact_rx`) must stay above `overlay_rx`
            //    so sustained remote P2P traffic cannot starve persistence or compaction.
            tokio::select! {
                biased;
                changed = self.shutdown_rx.changed() => {
                    if changed.is_err() || *self.shutdown_rx.borrow() {
                        break;
                    }
                }
                Some(done) = self.close_rx.recv() => {
                    let started = Instant::now();
                    self.handle_closed_ledger(done).await;
                    self.record_handler_elapsed("close_commit", started);
                }
                Some(done) = self.store_rx.recv() => {
                    let started = Instant::now();
                    self.handle_stored_ledger(done).await;
                    self.record_handler_elapsed("store", started);
                }
                Some(compact_res) = self.compact_rx.recv() => {
                    self.handle_compaction_result(compact_res);
                }
                _ = tokio::time::sleep_until(next_tick) => {}
                Some(ev) = self.overlay_rx.recv() => {
                    self.classify_overlay_event(ev);
                }
                Some(ev) = self.sync.next_fetch_event() => {
                    let started = Instant::now();
                    self.handle_fetch_event(ev).await;
                    self.record_handler_elapsed("fetch", started);
                }
                Some(body) = list_rx.recv() => {
                    match self.validator_list.ingest_verified_collection(&body, self.now_s()) {
                        Err(error) => {
                            warn!(error, "validator-list response ignored");
                        }
                        Ok(Some(collection)) => {
                            if self.last_vl_collection.as_ref() != Some(&collection) {
                                self.last_vl_collection = Some(collection.clone());
                                let sent = self
                                    .overlay
                                    .broadcast(&PeerMessage::ValidatorListCollection(collection))
                                    .await;
                                self.inc_tx("mtVALIDATOR_LIST_COLLECTION", sent as u64);
                            }
                        }
                        Ok(None) => {}
                    }
                    self.refresh_validator_list();
                }
                Some(queued) = self.admin_cmd_rx.recv() => {
                    let wait_us = u64::try_from(queued.enqueued_at.elapsed().as_micros())
                        .unwrap_or(u64::MAX);
                    self.rpc_metrics.record_queue_wait_us(wait_us);
                    let started = Instant::now();
                    self.handle_command(queued.cmd).await;
                    self.record_handler_elapsed("rpc", started);
                }
                Some(queued) = self.cmd_rx.recv() => {
                    let batch_started = Instant::now();
                    let mut next = Some(queued);
                    let mut handled = 0usize;
                    while let Some(item) = next {
                        let wait_us = u64::try_from(item.enqueued_at.elapsed().as_micros())
                            .unwrap_or(u64::MAX);
                        self.rpc_metrics.record_queue_wait_us(wait_us);
                        let started = Instant::now();
                        self.handle_command(item.cmd).await;
                        self.record_handler_elapsed("rpc", started);
                        handled += 1;
                        if handled >= 32 || batch_started.elapsed() >= Duration::from_millis(4) {
                            break;
                        }
                        next = self.cmd_rx.try_recv().ok();
                    }
                }
            }
        }

        if let Some(task) = list_task {
            task.abort();
            let _ = task.await;
        }
        // Wait for any in-flight off-loop close task to finish before draining
        // `ledger-writer` and syncing Bonneville on shutdown.
        self.close_tx = None;
        while self.close_in_flight {
            match self.close_rx.recv().await {
                Some(_) => self.close_in_flight = false,
                None => break,
            }
        }
        // Drain and join the off-loop storage writer before syncing on shutdown.
        // Close `store_rx` first so the writer thread can never block sending completions
        // back to us while we push remaining `pending_store_queue` items into `store_tx`.
        self.store_rx.close();
        if let Some(tx) = self.store_tx.as_ref() {
            while let Some(item) = self.pending_store_queue.pop_front() {
                if tx.send(item).is_err() {
                    break;
                }
            }
        }
        self.store_tx = None;
        if let Some(thread) = self.store_thread.take() {
            let _ = thread.join();
        }
        self.overlay.shutdown().await;
        self.ledger_mgr.sync_on_shutdown()?;
        Ok(())
    }

    pub(crate) fn bump_open_view_epoch(&mut self) {
        self.open_view_epoch = self.open_view_epoch.wrapping_add(1);
    }

    fn reset_open_view_epoch(&mut self) {
        self.open_view_epoch = self.open_view_epoch.wrapping_add(1);
        self.open_view_snapshot_cache = None;
    }

    fn tel_can_not_queue_dedup_ttl(&self) -> Duration {
        if self.is_subsecond() {
            TEL_CAN_NOT_QUEUE_DEDUP_TTL_SUBSECOND
        } else {
            TEL_CAN_NOT_QUEUE_DEDUP_TTL
        }
    }

    pub(crate) fn is_tel_can_not_queue_deduped(&self, tx_id: &Hash256) -> bool {
        let ttl = self.tel_can_not_queue_dedup_ttl();
        self.tel_can_not_queue_dedup
            .get(tx_id)
            .is_some_and(|ts| ts.elapsed() < ttl)
    }

    fn record_tel_can_not_queue_dedup(&mut self, tx_id: Hash256, now: Instant) {
        if !self.deferred_txs.contains_key(&tx_id) && !self.held_txs.contains_key(&tx_id) {
            self.seen_txs.remove(&tx_id);
            self.rebroadcasted_txs.remove(&tx_id);
        }
        if self.tel_can_not_queue_dedup.len() >= MAX_TEL_CAN_NOT_QUEUE_DEDUP_ENTRIES
            && !self.tel_can_not_queue_dedup.contains_key(&tx_id)
        {
            self.prune_tel_can_not_queue_dedup_at(now);
            if self.tel_can_not_queue_dedup.len() >= MAX_TEL_CAN_NOT_QUEUE_DEDUP_ENTRIES {
                if let Some((&oldest_id, _)) = self
                    .tel_can_not_queue_dedup
                    .iter()
                    .min_by_key(|(_, ts)| *ts)
                {
                    self.tel_can_not_queue_dedup.remove(&oldest_id);
                    self.overlay.unmark_tx_seen(oldest_id.0);
                }
            }
        }
        self.tel_can_not_queue_dedup.insert(tx_id, now);
    }

    pub(crate) fn prune_tel_can_not_queue_dedup_at(&mut self, now: Instant) {
        if self.tel_can_not_queue_dedup.is_empty() {
            return;
        }
        let ttl = self.tel_can_not_queue_dedup_ttl();
        let mut expired = Vec::new();
        self.tel_can_not_queue_dedup.retain(|&tx_id, &mut ts| {
            if now.saturating_duration_since(ts) >= ttl {
                expired.push(tx_id);
                false
            } else {
                true
            }
        });
        for tx_id in expired {
            if !self.deferred_txs.contains_key(&tx_id) && !self.held_txs.contains_key(&tx_id) {
                self.overlay.unmark_tx_seen(tx_id.0);
            }
        }
    }

    pub(crate) fn tx_batch_admit_budget(&self) -> Duration {
        if self.is_subsecond() {
            TX_BATCH_ADMIT_BUDGET_SUBSECOND
        } else {
            TX_BATCH_ADMIT_BUDGET_MAINNET
        }
    }

    fn push_verified_tx_requeue(
        &mut self,
        peer_id: PeerId,
        tx_id: Hash256,
        tx_msg: TMTransaction,
        tx_obj: xrpl_codec::STObject,
        flags: ApplyFlags,
    ) {
        let raw_len = tx_msg.raw_transaction.len();
        if self.verified_tx_requeue.len() >= MAX_VERIFIED_TX_REQUEUE
            || self.verified_tx_requeue_bytes.saturating_add(raw_len)
                > MAX_VERIFIED_TX_REQUEUE_BYTES
        {
            if !self.seen_txs.contains(&tx_id) {
                self.overlay.unmark_tx_seen(tx_id.0);
            }
            return;
        }
        let rules_fingerprint = flags
            .contains(ApplyFlags::PREVERIFIED_SIG)
            .then(|| self.open_view.rules().fingerprint());
        self.verified_tx_requeue_bytes = self.verified_tx_requeue_bytes.saturating_add(raw_len);
        self.verified_tx_requeue.push_back(VerifiedRequeuedTx {
            peer_id,
            tx_id,
            tx_msg,
            tx_obj,
            rules_fingerprint,
        });
    }

    pub(crate) async fn admit_verified_tx_slice_with_budget(
        &mut self,
        peer_id: PeerId,
        verified: Vec<(Hash256, TMTransaction, xrpl_codec::STObject, ApplyFlags)>,
        budget: Duration,
    ) -> usize {
        let started = Instant::now();
        let mut admitted = 0usize;
        let mut iter = verified.into_iter();
        while let Some((tx_id, tx_msg, tx_obj, flags)) = iter.next() {
            if admitted > 0 && started.elapsed() >= budget {
                self.push_verified_tx_requeue(peer_id, tx_id, tx_msg, tx_obj, flags);
                for (rem_id, rem_msg, rem_obj, rem_flags) in iter {
                    self.push_verified_tx_requeue(peer_id, rem_id, rem_msg, rem_obj, rem_flags);
                }
                break;
            }
            self.handle_inbound_transaction_decoded(Some(peer_id), tx_id, tx_msg, tx_obj, flags)
                .await;
            admitted += 1;
        }
        admitted
    }

    pub(crate) async fn drain_verified_tx_requeue_with_budget(
        &mut self,
        budget: Duration,
    ) -> usize {
        let started = Instant::now();
        let mut admitted = 0usize;
        while !self.verified_tx_requeue.is_empty() {
            if admitted > 0 && started.elapsed() >= budget {
                break;
            }
            let Some(item) = self.verified_tx_requeue.pop_front() else {
                break;
            };
            self.verified_tx_requeue_bytes = self
                .verified_tx_requeue_bytes
                .saturating_sub(item.tx_msg.raw_transaction.len());
            let flags = if item.rules_fingerprint == Some(self.open_view.rules().fingerprint()) {
                ApplyFlags::PREVERIFIED_SIG
            } else {
                ApplyFlags::NONE
            };
            self.handle_inbound_transaction_decoded(
                Some(item.peer_id),
                item.tx_id,
                item.tx_msg,
                item.tx_obj,
                flags,
            )
            .await;
            admitted += 1;
        }
        admitted
    }

    fn refresh_validator_list(&mut self) {
        let keys = self.validator_list.keys(&self.static_unl, self.now_s());
        self.engine.set_validator_signers(&keys);
        if keys.is_empty() {
            if self.cfg.standalone {
                self.overlay.set_trusted_signers(None);
            } else {
                self.overlay.set_trusted_signers(Some(HashSet::new()));
            }
        } else {
            let mut trusted = HashSet::with_capacity(keys.len() * 2 + 3);
            for (master, signing) in &keys {
                trusted.insert(master.as_bytes().to_vec());
                trusted.insert(signing.as_bytes().to_vec());
            }
            if !self.proposing {
                for b58 in CHALLENGER_TRACKED_KEYS {
                    if let Ok(pk) = NodePublicKey::from_base58(b58) {
                        trusted.insert(pk.as_bytes().to_vec());
                    }
                }
                if let Ok(custom) = std::env::var("CHALLENGER_RACE_TRACK_KEY") {
                    if let Ok(pk) = NodePublicKey::from_base58(custom.trim()) {
                        trusted.insert(pk.as_bytes().to_vec());
                    }
                }
            }
            self.overlay.set_trusted_signers(Some(trusted));
        }
    }

    async fn publish_telemetry_cache(&mut self) {
        self.last_telemetry_publish = Instant::now();
        if self.telemetry_tx.receiver_count() == 0 {
            return;
        }
        let snap = self.build_telemetry().await;
        let json_bytes = Arc::new(
            serde_json::to_vec(&snap)
                .unwrap_or_else(|_| br#"{"error":"telemetry serialization failed"}"#.to_vec()),
        );
        let prometheus_bytes = Arc::new(render_prometheus_metrics(&snap).into_bytes());
        let _ = self.telemetry_tx.send(Some(Arc::new(CachedTelemetry {
            json_bytes,
            prometheus_bytes,
        })));
    }

    async fn on_tick(&mut self) {
        self.flush_store_queue();
        self.prune_tel_can_not_queue_dedup_at(Instant::now());
        // If a prior validated tip publish contended on `flat_lock` during compaction/commit,
        // retry non-blockingly on the next tick so RPC readers regain a fresh Bonneville snapshot
        // (and compacted segments are not left pinned by carried-over snapshots).
        if self.tip_snapshot_retry_needed.load(Ordering::Relaxed) {
            self.publish_validated_tip();
        }
        if self.ws_streams.server_status_tx.receiver_count() > 0 {
            let peer_count = self.overlay.peer_count().await;
            let val_seq = self.ledger_mgr.validated().0;
            let server_status = self.server_state_str(peer_count, val_seq);
            if server_status != self.last_broadcast_server_state {
                self.last_broadcast_server_state = server_status;
                let ev = serde_json::json!({
                    "type": "serverStatus",
                    "load_base": 256u32,
                    "load_factor": 256u32,
                    "server_status": server_status,
                });
                if let Ok(text) = serde_json::to_string(&ev) {
                    let _ = self.ws_streams.server_status_tx.send(Arc::new(text));
                }
            }
        }
        if self.last_telemetry_publish.elapsed()
            >= Duration::from_millis(TELEMETRY_PUBLISH_INTERVAL_MS)
        {
            if !self.cfg.peer_private {
                let peer_count = self.overlay.peer_count().await;
                let (val_seq, val_hash) = self.ledger_mgr.validated();
                let (validated_seq, validated_hash, validated_close_time) = if val_seq > 0 {
                    (
                        Some(val_seq),
                        Some(hex::encode_upper(val_hash.as_bytes())),
                        self.ledger_mgr.get_header(&val_hash).map(|h| h.close_time),
                    )
                } else {
                    (None, None, None)
                };
                let unl_sites = self
                    .cfg
                    .validator_list
                    .as_ref()
                    .map(|(url, _)| vec![url.clone()])
                    .unwrap_or_default();
                let public_state = match self.server_state_str(peer_count, val_seq) {
                    "validating" | "proposing" => "full",
                    s => s,
                };
                self.overlay.update_crawl_info(CrawlServerInfo {
                    build_version: format!("challenger/{}", env!("CARGO_PKG_VERSION")),
                    complete_ledgers: self.ledger_mgr.complete_ledgers(),
                    server_domain: self.cfg.server_domain.clone(),
                    server_state: public_state.to_owned(),
                    validated_seq,
                    validated_hash,
                    validated_close_time,
                    unl_sites,
                });
            }
            self.publish_telemetry_cache().await;
        }
        if self.engine.parms().tx_cutover_before_close_ms > 0
            && self.last_cutover_refresh.elapsed()
                >= Duration::from_secs(ADAPTIVE_CUTOVER_REFRESH_INTERVAL_S)
        {
            self.last_cutover_refresh = Instant::now();
            let active_peers = self.overlay.peers().await;
            let has_fixed = !self.cfg.ips_fixed.is_empty();
            // When `[ips_fixed]` is configured, sample only fixed peers (never falling back to
            // untrusted inbound peers; if no fixed peer has an RTT sample yet, `rtts_ms` stays
            // empty and `compute_adaptive_tx_cutover_ms` retains the safety-clamped configured floor).
            let rtts_ms: Vec<u64> = active_peers
                .iter()
                .filter(|p| {
                    p.state == PeerState::Active
                        && (!has_fixed || self.cfg.ips_fixed.iter().any(|f| f.ip() == p.addr.ip()))
                })
                .filter_map(|p| {
                    p.latency
                        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                })
                .collect();
            let parms = self.engine.parms();
            let open_floor = parms.ledger_idle_interval_ms.min(parms.ledger_min_close_ms);
            self.pending_tx_cutover_ms = compute_adaptive_tx_cutover_ms(
                parms.tx_cutover_before_close_ms,
                open_floor,
                &rtts_ms,
            );
        }
        if !self.compaction_in_flight
            && self.last_compaction_check.elapsed() >= self.compaction_check_interval
        {
            let (lcl_seq, _) = self.ledger_mgr.lcl();
            let (pending_ledgers, pending_tx_sets) = self.sync.pending_counts();
            // Use the per-window stall max (resetting each check) and cap consecutive deferrals
            // at 3 so a single historical event-loop stall can never permanently disable compaction.
            let window_stall_ms = std::mem::take(&mut self.compaction_window_max_stall_ms);
            let defer = self.compaction_consecutive_deferrals < 3
                && self.decider.should_defer_compaction(
                    matches!(self.engine.phase(), ConsensusPhase::Establish),
                    256 - (lcl_seq % 256),
                    window_stall_ms,
                    pending_ledgers + pending_tx_sets,
                );
            if defer {
                self.compaction_consecutive_deferrals =
                    self.compaction_consecutive_deferrals.saturating_add(1);
                self.last_compaction_check = Instant::now();
                self.compaction_check_interval = Duration::from_secs(10);
            } else {
                self.compaction_consecutive_deferrals = 0;
                self.last_compaction_check = Instant::now();
                self.compaction_check_interval = next_compaction_check_interval(
                    self.cfg.resolved_node_db_path.to_string_lossy().as_bytes(),
                );
                if let Some(flat_lock) = self.ledger_mgr.flat_state() {
                    self.compaction_in_flight = true;
                    let tx = self.compact_tx.clone();
                    tokio::task::spawn_blocking(move || {
                        let res =
                            (|| -> Result<Option<xrpl_bonneville::CompactStats>, ValidatorError> {
                                let t_begin = Instant::now();
                                let job = {
                                    let mut guard = flat_lock.lock().map_err(|_| {
                                        ValidatorError::Database(
                                            "bonneville flat state lock poisoned".into(),
                                        )
                                    })?;
                                    guard
                                        .begin_compaction(xrpl_bonneville::CompactOptions {
                                            min_dead_ratio: 0.25,
                                            force_all: false,
                                            min_reclaim_bytes:
                                                BONNEVILLE_COMPACTION_MIN_RECLAIM_BYTES,
                                            include_active_segment: false,
                                        })
                                        .map_err(|e| ValidatorError::Database(e.to_string()))?
                                };
                                let begin_ms = t_begin.elapsed().as_millis();
                                let Some(job) = job else {
                                    return Ok(None);
                                };
                                let t_exec = Instant::now();
                                let output = job
                                    .execute()
                                    .map_err(|e| ValidatorError::Database(e.to_string()))?;
                                let execute_ms = t_exec.elapsed().as_millis();
                                let t_prep = Instant::now();
                                let pending = {
                                    let mut guard = flat_lock.lock().map_err(|_| {
                                        ValidatorError::Database(
                                            "bonneville flat state lock poisoned".into(),
                                        )
                                    })?;
                                    guard
                                        .prepare_compaction_commit(output)
                                        .map_err(|e| ValidatorError::Database(e.to_string()))?
                                };
                                let prepare_ms = t_prep.elapsed().as_millis();
                                let t_write = Instant::now();
                                pending
                                    .write_checkpoint_tmp()
                                    .map_err(|e| ValidatorError::Database(e.to_string()))?;
                                let write_tmp_ms = t_write.elapsed().as_millis();
                                let t_fin = Instant::now();
                                let stats = {
                                    let mut guard = flat_lock.lock().map_err(|_| {
                                        ValidatorError::Database(
                                            "bonneville flat state lock poisoned".into(),
                                        )
                                    })?;
                                    guard
                                        .finalize_compaction_commit(pending)
                                        .map_err(|e| ValidatorError::Database(e.to_string()))?
                                };
                                let finalize_ms = t_fin.elapsed().as_millis();
                                info!(
                                    begin_ms,
                                    execute_ms,
                                    prepare_ms,
                                    write_tmp_ms,
                                    finalize_ms,
                                    segments = stats.segments_compacted,
                                    bytes_reclaimed = stats.bytes_reclaimed,
                                    "Bonneville background compaction phases"
                                );
                                Ok(Some(stats))
                            })();
                        let _ = tx.blocking_send(res);
                    });
                }
            }
        }
        if !self.cfg.standalone
            && !self.cfg.peer_private
            && self.last_endpoints_gossip.elapsed()
                >= Duration::from_secs(ENDPOINTS_GOSSIP_INTERVAL_S)
        {
            self.last_endpoints_gossip = Instant::now();
            self.gossip_endpoints().await;
            if self.decider.is_enabled() {
                let peers = self.overlay.peers().await;
                let (evict_id, redial_addrs) = self
                    .decider
                    .maybe_evaluate_peers(&peers, &self.cfg.ips_fixed);
                if let Some(evict_id) = evict_id {
                    let _ = self.overlay.disconnect(evict_id).await;
                }
                for addr in redial_addrs.into_iter().take(4) {
                    let overlay = self.overlay.clone();
                    tokio::spawn(async move {
                        let _ = overlay.connect(addr).await;
                    });
                }
            }
        }
        let now_s = self.now_s();
        let now_ms = self.now_mono_ms();

        if self.cfg.standalone {
            let open_elapsed = self.open_started.elapsed();
            let has_txs = self.open_view.tx_count() > 0 || !self.deferred_txs.is_empty();
            let should_sim = match self.engine.phase() {
                ConsensusPhase::Open => {
                    (has_txs && open_elapsed >= Duration::from_millis(STANDALONE_TX_BATCH_MS))
                        || open_elapsed >= Duration::from_millis(STANDALONE_IDLE_CLOSE_MS)
                }
                ConsensusPhase::Establish => true,
                ConsensusPhase::Processing | ConsensusPhase::Accepted => false,
            };
            if should_sim {
                self.refresh_flag_pseudo_txs();
                let actions = self.engine.simulate(now_s, now_ms, Some(100));
                self.process_actions(actions).await;
            }
            return;
        }

        if self.validator_list.clear_expired(now_s) {
            self.refresh_validator_list();
        }
        if let Some(hash) = self.bootstrap {
            // Wait for the off-loop writer to return the in-RAM snapshot instead of
            // reloading the just-written ledger from disk on the main event loop.
            if self.pending_store_hashes.contains_key(&hash) {
                return;
            }
            if let Some(header) = self.ledger_mgr.get_header(&hash) {
                if let Err(e) = self.finish_bootstrap(header).await {
                    warn!(error = %e, "could not install bootstrap ledger");
                }
            } else {
                self.sync
                    .start_acquire_ledger(hash, None, now_ms, &self.ledger_mgr, &self.overlay)
                    .await;
                self.sync
                    .poll_retries(now_ms, &self.ledger_mgr, &self.overlay)
                    .await;
            }
            return;
        }
        self.refresh_flag_pseudo_txs();
        let actions = self.engine.timer_entry(now_s, now_ms);
        self.process_actions(actions).await;
        self.sync
            .poll_retries(now_ms, &self.ledger_mgr, &self.overlay)
            .await;
    }

    fn publish_validated_tip(&self) {
        self.publish_validated_tip_inner(false);
    }

    fn publish_validated_tip_force(&self) {
        self.publish_validated_tip_inner(true);
    }

    fn publish_validated_tip_inner(&self, force_refresh: bool) {
        let (validated_seq, validated_hash) = self.ledger_mgr.validated();
        let (lcl_seq, lcl_hash) = self.ledger_mgr.lcl();
        let (durable_seq, durable_hash) = self.ledger_mgr.durable_validated();
        let has_flat = self.ledger_mgr.has_bonneville();
        let retry_needed = self.tip_snapshot_retry_needed.load(Ordering::Relaxed);

        let prev = self.validated_tip_tx.borrow().clone();
        let tip_metadata_unchanged = prev.validated_seq == validated_seq
            && prev.validated_hash == validated_hash
            && prev.lcl_seq == lcl_seq
            && prev.lcl_hash == lcl_hash
            && prev.durable_seq == durable_seq
            && prev.durable_hash == durable_hash;
        let validated_unchanged = !force_refresh
            && !retry_needed
            && prev.validated_seq == validated_seq
            && prev.validated_hash == validated_hash
            && (prev.validated_snapshot.is_some() || !has_flat);

        if validated_unchanged && tip_metadata_unchanged {
            return;
        }

        let next = if validated_unchanged {
            // Only lcl or durable tip moved; reuse the immutable validated snapshot,
            // recent_snapshots, and pre-serialized envelopes without touching flat_lock.
            Arc::new(PublishedTip {
                validated_seq: prev.validated_seq,
                validated_hash: prev.validated_hash,
                lcl_seq,
                lcl_hash,
                validated_header: prev.validated_header.clone(),
                validated_snapshot: prev.validated_snapshot.clone(),
                rules: prev.rules.clone(),
                fees: prev.fees,
                durable_seq,
                durable_hash,
                ledger_closed_envelope: Arc::clone(&prev.ledger_closed_envelope),
                ledger_header_envelope: prev.ledger_header_envelope.clone(),
                header_raw_hex: prev.header_raw_hex.clone(),
                header_meta_json: prev.header_meta_json.clone(),
                tx_store: prev.tx_store.clone(),
                recent_validated: Arc::clone(&prev.recent_validated),
                recent_snapshots: Arc::clone(&prev.recent_snapshots),
                network_id: prev.network_id,
                complete_ledgers: Arc::from(self.ledger_mgr.complete_ledgers()),
                validated_txn_count: prev.validated_txn_count,
            })
        } else {
            let (tip, contended) = build_published_tip_with_prev(&self.ledger_mgr, Some(&prev));
            self.tip_snapshot_retry_needed
                .store(contended, Ordering::Relaxed);
            if contended && tip_metadata_unchanged {
                return;
            }
            tip
        };
        let _ = self.validated_tip_tx.send(next);
    }

    async fn finish_bootstrap(&mut self, header: LedgerHeader) -> Result<(), ValidatorError> {
        let hash = header.hash256();
        let seq = header.ledger_seq;
        let snapshot = self.ledger_mgr.anchor_bootstrap(hash, seq)?;
        self.open_view = self.ledger_mgr.new_open_view()?;
        self.reset_open_view_epoch();
        self.tx_queue.refresh_fee_levels_if_changed(&self.open_view);
        let (tx_count, fee_levels) = closed_ledger_fee_levels(&snapshot.tx_map, &self.open_view);
        let evicted = self
            .tx_queue
            .update_from_closed_ledger_with_evicted(tx_count, fee_levels);
        self.cleanup_evicted_tx_queue_ids(evicted);
        self.update_negative_unl(&snapshot);
        self.engine.set_initial_checkpoint(
            snapshot.header.clone(),
            self.now_s(),
            self.now_mono_ms(),
        );
        self.bootstrap = None;
        self.publish_validated_tip();
        self.open_started = Instant::now();
        self.overlay
            .update_local_ledger(Some(hash), Some(Hash256(header.parent_hash)), Some(seq))
            .await;
        let (first, last) = self.ledger_mgr.validated_seq_bounds();
        let status = build_status_change(
            self.is_actively_proposing(),
            NodeEvent::NeAcceptedLedger,
            &header,
            self.now_s(),
            first,
            last,
        );
        self.overlay
            .broadcast(&PeerMessage::StatusChange(status))
            .await;
        info!(%hash, seq, "installed operator-pinned network checkpoint");
        Ok(())
    }

    async fn build_endpoints_message(&self) -> Option<TMEndpoints> {
        if self.cfg.standalone || self.cfg.peer_private {
            return None;
        }
        let listen_port = self.overlay.local_addr().port();
        if listen_port == 0 {
            return None;
        }
        let mut endpoints_v2 = Vec::with_capacity(9);
        // `hops == 0` with unspecified IP tells `rippled`'s PeerFinder to pair our observed
        // remote IP with our listening peer port and gossip it at `hops == 1`.
        endpoints_v2.push(TMEndpointV2 {
            endpoint: format!("0.0.0.0:{listen_port}"),
            hops: 0,
        });
        for addr in self.overlay.gossip_eligible_peers(8) {
            endpoints_v2.push(TMEndpointV2 {
                endpoint: addr.to_string(),
                hops: 1,
            });
        }
        Some(TMEndpoints {
            version: 2,
            endpoints_v2,
        })
    }

    async fn gossip_endpoints(&mut self) {
        if self.cfg.standalone || self.cfg.peer_private {
            return;
        }
        let listen_port = self.overlay.local_addr().port();
        if listen_port == 0 {
            return;
        }
        let overlay = self.overlay.clone();
        // Run periodic endpoint gossip off the consensus event loop so querying peers
        // and broadcasting TMEndpoints never stalls `on_tick`.
        tokio::spawn(async move {
            let mut endpoints_v2 = Vec::with_capacity(9);
            endpoints_v2.push(TMEndpointV2 {
                endpoint: format!("0.0.0.0:{listen_port}"),
                hops: 0,
            });
            for addr in overlay.gossip_eligible_peers(8) {
                endpoints_v2.push(TMEndpointV2 {
                    endpoint: addr.to_string(),
                    hops: 1,
                });
            }
            let msg = TMEndpoints {
                version: 2,
                endpoints_v2,
            };
            let _ = overlay.broadcast(&PeerMessage::Endpoints(msg)).await;
        });
    }

    async fn handle_overlay_event(&mut self, ev: OverlayEvent) {
        match ev {
            OverlayEvent::PeerConnected(info) => {
                if self.cfg.peer_private && info.direction == PeerDirection::Inbound {
                    let allowed = self
                        .cfg
                        .ips_fixed
                        .iter()
                        .any(|fixed| fixed.ip() == info.addr.ip());
                    if !allowed {
                        warn!(
                            peer = %info.addr,
                            peer_id = %info.id,
                            "disconnecting unauthorized inbound peer (peer_private=true, IP not in [ips_fixed])"
                        );
                        let _ = self.overlay.disconnect(info.id).await;
                        return;
                    }
                }
                let peer_count = self.overlay.peer_count().await;
                info!(
                    peer = %info.addr,
                    dir = ?info.direction,
                    tls = info
                        .tls_version
                        .as_deref()
                        .unwrap_or(if info.tls { "TLS" } else { "plain" }),
                    peers = peer_count,
                    "peer connected"
                );
                self.sync
                    .on_peer_connected(info.id, info.protocol_version, info.ledger_seq);
                self.sync
                    .on_peer_ready(self.now_mono_ms(), &self.overlay)
                    .await;
                let (_, lcl_hash) = self.ledger_mgr.lcl();
                if let Some(header) = self.ledger_mgr.get_header(&lcl_hash) {
                    let (first_seq, last_seq) = self.ledger_mgr.validated_seq_bounds();
                    let status = build_status_change(
                        self.is_actively_proposing(),
                        NodeEvent::NeAcceptedLedger,
                        &header,
                        self.now_s(),
                        first_seq,
                        last_seq,
                    );
                    if self
                        .overlay
                        .send_to(info.id, &PeerMessage::StatusChange(status))
                        .await
                        .is_ok()
                    {
                        self.inc_tx("mtSTATUS_CHANGE", 1);
                    }
                }
                if let Some(ref collection) = self.last_vl_collection {
                    if self
                        .overlay
                        .send_to(
                            info.id,
                            &PeerMessage::ValidatorListCollection(collection.clone()),
                        )
                        .await
                        .is_ok()
                    {
                        self.inc_tx("mtVALIDATOR_LIST_COLLECTION", 1);
                    }
                }
                if let Some(val) = &self.last_self_validation {
                    let tm_val = TMValidation {
                        validation: val.raw_bytes.clone(),
                        checked_signature: Some(true),
                        hops: Some(0),
                        sig_preverified: false,
                    };
                    if self
                        .overlay
                        .send_to(info.id, &PeerMessage::Validation(tm_val))
                        .await
                        .is_ok()
                    {
                        self.inc_tx("mtVALIDATION", 1);
                    }
                }
                if let Some(manifest) = self
                    .cfg
                    .validator_keys
                    .as_ref()
                    .and_then(|vk| vk.manifest.as_ref())
                {
                    let tm_man = TMManifests {
                        list: vec![TMManifest {
                            stobject: manifest.clone(),
                        }],
                        history: None,
                    };
                    if self
                        .overlay
                        .send_to(info.id, &PeerMessage::Manifests(tm_man))
                        .await
                        .is_ok()
                    {
                        self.inc_tx("mtMANIFESTS", 1);
                    }
                }
                if let Some(ep_msg) = self.build_endpoints_message().await {
                    if self
                        .overlay
                        .send_to(info.id, &PeerMessage::Endpoints(ep_msg))
                        .await
                        .is_ok()
                    {
                        self.inc_tx("mtENDPOINTS", 1);
                    }
                }
            }
            OverlayEvent::PeerDisconnected {
                peer_id, reason, ..
            } => {
                self.sync.on_peer_disconnected(peer_id);
                let peer_count = self.overlay.peer_count().await;
                info!(
                    peer_id = %peer_id,
                    reason = %reason,
                    peers = peer_count,
                    "peer disconnected"
                );
            }
            OverlayEvent::Message {
                peer_id,
                public_key,
                message,
            } => {
                self.handle_peer_message(peer_id, public_key, message).await;
            }
        }
    }

    async fn handle_peer_message(
        &mut self,
        peer_id: PeerId,
        public_key: NodePublicKey,
        msg: PeerMessage,
    ) {
        let now_s = self.now_s();
        let now_ms = self.now_mono_ms();
        let rx_name = message_type_wire_name(msg.message_type());
        self.inc_rx(&rx_name, 1);

        match msg {
            PeerMessage::Endpoints(message)
                if !self.cfg.standalone && !self.cfg.peer_private && message.version == 2 =>
            {
                let Some(peer) = self
                    .overlay
                    .peers()
                    .await
                    .into_iter()
                    .find(|p| p.id == peer_id)
                else {
                    return;
                };
                for entry in message.endpoints_v2.into_iter().take(32) {
                    if let Some(addr) = discovered_addr(&entry.endpoint, entry.hops, peer.addr) {
                        let _ = self.discovery_tx.try_send(addr);
                    }
                }
            }
            PeerMessage::Manifests(manifests) => {
                let mut changed = false;
                for manifest in manifests.list.into_iter().take(32) {
                    if self
                        .validator_list
                        .ingest_peer_manifest(&manifest.stobject, &self.static_unl)
                    {
                        changed = true;
                        if self.ws_streams.manifest_tx.receiver_count() > 0 {
                            if let Some(text) = format_manifest_received_json(&manifest.stobject) {
                                let _ = self.ws_streams.manifest_tx.send(Arc::new(text));
                            }
                        }
                    }
                }
                if changed {
                    self.refresh_validator_list();
                }
            }
            PeerMessage::ValidatorListCollection(collection) => {
                if self.cfg.validator_list.is_some() {
                    if let Some(body) = vl_collection_to_json(&collection) {
                        match self
                            .validator_list
                            .ingest_verified_collection(&body, self.now_s())
                        {
                            Ok(Some(verified_collection)) => {
                                if self.last_vl_collection.as_ref() != Some(&verified_collection) {
                                    self.last_vl_collection = Some(verified_collection);
                                }
                                self.refresh_validator_list();
                            }
                            Ok(None) => {}
                            Err(error) => {
                                debug!(peer_id = %peer_id, error, "peer TMValidatorListCollection ignored");
                            }
                        }
                    }
                }
            }
            PeerMessage::StatusChange(sc) => {
                if let Some(seq) = sc.ledger_seq {
                    self.sync.update_peer_seq(peer_id, seq);
                }
            }
            PeerMessage::Transaction(tx_msg) if self.bootstrap.is_none() => {
                self.handle_inbound_transaction(Some(peer_id), tx_msg).await;
            }
            PeerMessage::Transactions(mut batch) if self.bootstrap.is_none() => {
                let slice_cap = if self.is_subsecond() {
                    256
                } else {
                    TX_BATCH_SLICE_CAP
                };
                let take = batch.transactions.len().min(slice_cap);
                let slice: Vec<_> = batch.transactions.drain(..take).collect();
                if !batch.transactions.is_empty() {
                    self.bulk_overlay_queue.push_front(OverlayEvent::Message {
                        peer_id,
                        public_key,
                        message: PeerMessage::Transactions(batch),
                    });
                }
                let max_open = self.effective_max_open_txs();
                let max_bytes = self.effective_max_tx_pool_bytes();
                if self.deferred_txs.len() >= max_open || self.deferred_txs_bytes >= max_bytes {
                    for tx_msg in &slice {
                        let id = tx_msg.transaction_id();
                        if !self.seen_txs.contains(&id) {
                            self.overlay.unmark_tx_seen(id.0);
                        }
                    }
                    return;
                }
                let mut projected_count = self.deferred_txs.len();
                let mut projected_bytes = self.deferred_txs_bytes;
                let mut batch_seen = HashSet::with_capacity(slice.len());
                let unseen: Vec<(Hash256, TMTransaction)> = slice
                    .into_iter()
                    .filter_map(|tx_msg| {
                        let raw_len = tx_msg.raw_transaction.len();
                        if raw_len > 1_048_576 {
                            return None;
                        }
                        let tx_id = tx_msg.transaction_id();
                        if self.seen_txs.contains(&tx_id)
                            || self.is_tel_can_not_queue_deduped(&tx_id)
                            || !batch_seen.insert(tx_id)
                        {
                            return None;
                        }
                        if projected_count >= max_open
                            || projected_bytes.saturating_add(raw_len) > max_bytes
                        {
                            self.overlay.unmark_tx_seen(tx_id.0);
                            return None;
                        }
                        projected_count = projected_count.saturating_add(1);
                        projected_bytes = projected_bytes.saturating_add(raw_len);
                        Some((tx_id, tx_msg))
                    })
                    .collect();
                if unseen.len() >= 4 {
                    use rayon::prelude::*;
                    enum PreverifyOutcome {
                        Verified(Hash256, TMTransaction, xrpl_codec::STObject, ApplyFlags),
                        Shed(Hash256),
                        Bad,
                    }
                    let rules = self.open_view.rules().clone();
                    let is_open = self.engine.phase() == ConsensusPhase::Open;
                    let deferred_slots = &self.deferred_slots;
                    let outcomes: Vec<PreverifyOutcome> = sig_verify_pool().install(|| {
                        unseen
                            .into_par_iter()
                            .map(|(tx_id, tx_msg)| {
                                let Ok(tx_obj) = tx_msg.decode_stobject() else {
                                    return PreverifyOutcome::Bad;
                                };
                                if is_pseudo_tx(&tx_obj) {
                                    return PreverifyOutcome::Bad;
                                }
                                if !is_open {
                                    let (acct, seq_proxy) = tx_account_seq(&tx_obj);
                                    if deferred_slots.contains_key(&(acct, seq_proxy)) {
                                        return PreverifyOutcome::Shed(tx_id);
                                    }
                                }
                                if !xrpl_tx_engine::check_preflight_signatures(
                                    &tx_obj,
                                    ApplyFlags::NONE,
                                    &rules,
                                )
                                .is_tes_success()
                                {
                                    return PreverifyOutcome::Bad;
                                }
                                PreverifyOutcome::Verified(
                                    tx_id,
                                    tx_msg,
                                    tx_obj,
                                    ApplyFlags::PREVERIFIED_SIG,
                                )
                            })
                            .collect()
                    });
                    let mut bad_count: u32 = 0;
                    let mut verified = Vec::with_capacity(outcomes.len());
                    for outcome in outcomes {
                        match outcome {
                            PreverifyOutcome::Verified(tx_id, tx_msg, tx_obj, flags) => {
                                verified.push((tx_id, tx_msg, tx_obj, flags));
                            }
                            PreverifyOutcome::Shed(tx_id) => {
                                self.overlay.unmark_tx_seen(tx_id.0);
                            }
                            PreverifyOutcome::Bad => {
                                bad_count = bad_count.saturating_add(1);
                            }
                        }
                    }
                    if bad_count > 0 {
                        self.record_peer_bad_tx(peer_id, bad_count).await;
                    }
                    let budget = self.tx_batch_admit_budget();
                    let _ = self
                        .admit_verified_tx_slice_with_budget(peer_id, verified, budget)
                        .await;
                } else {
                    let budget = self.tx_batch_admit_budget();
                    let started = Instant::now();
                    let mut admitted = 0usize;
                    let mut iter = unseen.into_iter();
                    while let Some((_tx_id, tx_msg)) = iter.next() {
                        if admitted > 0 && started.elapsed() >= budget {
                            let mut remaining = Vec::with_capacity(1 + iter.len());
                            remaining.push(tx_msg);
                            remaining.extend(iter.map(|(_, m)| m));
                            self.bulk_overlay_queue.push_front(OverlayEvent::Message {
                                peer_id,
                                public_key,
                                message: PeerMessage::Transactions(xrpl_overlay::TMTransactions {
                                    transactions: remaining,
                                }),
                            });
                            break;
                        }
                        self.handle_inbound_transaction(Some(peer_id), tx_msg).await;
                        admitted += 1;
                    }
                }
            }
            PeerMessage::ProposeSet(tm_prop) if self.bootstrap.is_none() => {
                let sig_preverified = tm_prop.sig_preverified;
                let Ok(pk) = NodePublicKey::from_slice(&tm_prop.node_pub_key) else {
                    return;
                };
                let peer_prop = PeerProposal {
                    proposal: Proposal {
                        node_id: pk.node_id(),
                        prev_ledger: tm_prop.previous_ledger,
                        position: tm_prop.current_tx_hash,
                        propose_seq: tm_prop.propose_seq,
                        close_time: tm_prop.close_time,
                        time_seen: now_s,
                    },
                    public_key: pk,
                    signature: tm_prop.signature,
                };
                let sup_id = peer_prop.suppression_id();
                if self.seen_proposals.contains(&sup_id) {
                    return;
                }
                self.decider.record_first_seen(peer_id);
                let pos_hash = peer_prop.proposal.position;
                if !pos_hash.is_zero() {
                    self.sync.add_tx_set_hint(pos_hash, peer_id);
                }
                match self
                    .engine
                    .peer_proposal_with_preverified(now_s, peer_prop, sig_preverified)
                {
                    Ok(actions) => {
                        self.seen_proposals.insert(sup_id);
                        self.process_actions_from(actions, Some(peer_id)).await;
                    }
                    Err(e) => debug!(?peer_id, error = %e, "ignoring invalid/untrusted proposal"),
                }
            }
            PeerMessage::Validation(tm_val) if self.bootstrap.is_none() => {
                let key = tm_val.key();
                if !self.seen_validations.insert(key) {
                    return;
                }
                self.decider.record_first_seen(peer_id);
                let Ok(val) = SignedValidation::from_bytes_with_preverified(
                    &tm_val.validation,
                    now_s,
                    tm_val.sig_preverified,
                ) else {
                    debug!(?peer_id, "ignoring malformed/invalid TMValidation");
                    return;
                };
                self.record_validation_arrival(&val, false);
                let actions = self.engine.peer_validation_verified(now_s, val);
                self.refresh_flag_pseudo_txs();
                self.process_actions_from(actions, Some(peer_id)).await;
            }
            PeerMessage::GetLedger(req) => {
                const MIN_GET_LEDGER_OUTBOUND_BUDGET: usize = 64 * 1024;
                if self.overlay.remaining_bulk_write_budget(peer_id)
                    < MIN_GET_LEDGER_OUTBOUND_BUDGET
                {
                    debug!(
                        ?peer_id,
                        "skipping TMGetLedger reply because peer outbound bulk write budget is exhausted"
                    );
                    return;
                }
                match self
                    .sync
                    .prepare_get_ledger_reply(peer_id, &req, &self.ledger_mgr)
                {
                    GetLedgerReply::Ready(reply) => {
                        if self.overlay.send_ledger_data(peer_id, reply).await.is_ok() {
                            self.inc_tx("mtLEDGER_DATA", 1);
                        }
                    }
                    GetLedgerReply::OffloadMap {
                        hash,
                        seq,
                        map,
                        use_v2_3,
                    } => {
                        let permit = Arc::clone(&self.get_ledger_semaphore)
                            .try_acquire_owned()
                            .ok();
                        match permit {
                            Some(permit) => {
                                let overlay = self.overlay.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let reply = tokio::task::spawn_blocking(move || {
                                        crate::sync::SyncEngine::reply_from_map(
                                            hash, seq, &map, &req, use_v2_3,
                                        )
                                    })
                                    .await;
                                    if let Ok(reply) = reply {
                                        let _ = overlay.send_ledger_data(peer_id, reply).await;
                                    }
                                });
                                self.inc_tx("mtLEDGER_DATA", 1);
                            }
                            None => {
                                let busy_reply = xrpl_overlay::messages::TMLedgerData {
                                    ledger_hash: hash,
                                    ledger_seq: seq,
                                    info_type: req.itype,
                                    nodes: Vec::new(),
                                    request_cookie: req.request_cookie.map(|c| c as u32),
                                    error: Some(xrpl_overlay::messages::TMReplyError::ReNoLedger),
                                };
                                if self
                                    .overlay
                                    .send_ledger_data(peer_id, busy_reply)
                                    .await
                                    .is_ok()
                                {
                                    self.inc_tx("mtLEDGER_DATA", 1);
                                }
                            }
                        }
                    }
                    GetLedgerReply::OffloadSnapshot { snap, use_v2_3 } => {
                        let permit = Arc::clone(&self.get_ledger_semaphore)
                            .try_acquire_owned()
                            .ok();
                        match permit {
                            Some(permit) => {
                                let overlay = self.overlay.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let reply = tokio::task::spawn_blocking(move || {
                                        crate::sync::reply_from_snapshot(&snap, &req, use_v2_3)
                                    })
                                    .await;
                                    if let Ok(reply) = reply {
                                        let _ = overlay.send_ledger_data(peer_id, reply).await;
                                    }
                                });
                                self.inc_tx("mtLEDGER_DATA", 1);
                            }
                            None => {
                                let busy_reply = xrpl_overlay::messages::TMLedgerData {
                                    ledger_hash: snap.header.hash256(),
                                    ledger_seq: snap.header.ledger_seq,
                                    info_type: req.itype,
                                    nodes: Vec::new(),
                                    request_cookie: req.request_cookie.map(|c| c as u32),
                                    error: Some(xrpl_overlay::messages::TMReplyError::ReNoLedger),
                                };
                                if self
                                    .overlay
                                    .send_ledger_data(peer_id, busy_reply)
                                    .await
                                    .is_ok()
                                {
                                    self.inc_tx("mtLEDGER_DATA", 1);
                                }
                            }
                        }
                    }
                    GetLedgerReply::Offload {
                        hash,
                        seq,
                        use_v2_3,
                    } => {
                        const MAX_DISK_SERVE_OBJECTS: usize = 100_000;
                        let store_too_large =
                            self.ledger_mgr.nodestore_stats().object_count > MAX_DISK_SERVE_OBJECTS;
                        let permit = if store_too_large {
                            Err(())
                        } else {
                            Arc::clone(&self.get_ledger_semaphore)
                                .try_acquire_owned()
                                .map_err(|_| ())
                        };
                        let Ok(permit) = permit else {
                            let busy_reply = xrpl_overlay::messages::TMLedgerData {
                                ledger_hash: hash,
                                ledger_seq: seq,
                                info_type: req.itype,
                                nodes: Vec::new(),
                                request_cookie: req.request_cookie.map(|c| c as u32),
                                error: Some(xrpl_overlay::messages::TMReplyError::ReNoLedger),
                            };
                            if self
                                .overlay
                                .send_ledger_data(peer_id, busy_reply)
                                .await
                                .is_ok()
                            {
                                self.inc_tx("mtLEDGER_DATA", 1);
                            }
                            return;
                        };
                        let store = self.ledger_mgr.node_store();
                        let overlay = self.overlay.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let reply = tokio::task::spawn_blocking(move || {
                                serve_get_ledger_from_store(store.as_ref(), hash, &req, use_v2_3)
                            })
                            .await;
                            if let Ok(reply) = reply {
                                let _ = overlay.send_ledger_data(peer_id, reply).await;
                            }
                        });
                        self.inc_tx("mtLEDGER_DATA", 1);
                    }
                    GetLedgerReply::OffloadFlat {
                        hash,
                        header,
                        node_ids,
                        use_v2_3,
                    } => {
                        let cookie = req.request_cookie.map(|c| c as u32);
                        let permit = Arc::clone(&self.get_ledger_semaphore)
                            .try_acquire_owned()
                            .ok();
                        let flat = self.ledger_mgr.flat_state();
                        match (permit, flat) {
                            (Some(permit), Some(flat)) => {
                                let overlay = self.overlay.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let reply = tokio::task::spawn_blocking(move || {
                                        serve_get_ledger_from_flat(
                                            flat.as_ref(),
                                            hash,
                                            &header,
                                            &node_ids,
                                            cookie,
                                            use_v2_3,
                                        )
                                    })
                                    .await;
                                    if let Ok(reply) = reply {
                                        let _ = overlay.send_ledger_data(peer_id, reply).await;
                                    }
                                });
                                self.inc_tx("mtLEDGER_DATA", 1);
                            }
                            _ => {
                                let busy_reply = xrpl_overlay::messages::TMLedgerData {
                                    ledger_hash: hash,
                                    ledger_seq: header.ledger_seq,
                                    info_type: req.itype,
                                    nodes: Vec::new(),
                                    request_cookie: cookie,
                                    error: Some(xrpl_overlay::messages::TMReplyError::ReNoLedger),
                                };
                                if self
                                    .overlay
                                    .send_ledger_data(peer_id, busy_reply)
                                    .await
                                    .is_ok()
                                {
                                    self.inc_tx("mtLEDGER_DATA", 1);
                                }
                            }
                        }
                    }
                }
            }
            PeerMessage::HaveTransactionSet(have) if self.bootstrap.is_none() => {
                if have.status == TxSetStatus::TsHave && !have.hash.is_zero() {
                    self.sync.record_have_tx_set(have.hash, peer_id);
                }
            }
            PeerMessage::LedgerData(ldata) => {
                match self
                    .sync
                    .handle_ledger_data(peer_id, ldata, now_ms, &mut self.ledger_mgr, &self.overlay)
                    .await
                {
                    Ok(Some(CompletedSync::Ledger(hdr))) => {
                        self.on_acquired_ledger_stored(hdr, now_s, now_ms).await;
                    }
                    Ok(Some(CompletedSync::TxSet(ts))) => {
                        let actions = self.engine.got_tx_set(now_s, ts);
                        self.process_actions(actions).await;
                    }
                    Ok(None) => {}
                    Err(e) => debug!(?peer_id, error = %e, "handle_ledger_data failed"),
                }
            }
            _ => {}
        }
    }

    async fn handle_fetch_event(&mut self, event: FetchEvent) {
        let now_ms = self.now_mono_ms();
        let Some(finished) = self
            .sync
            .handle_fetch_event(event, now_ms, &self.ledger_mgr, &self.overlay)
            .await
        else {
            return;
        };

        let hash = finished.hash;
        let header = finished.header;
        let trees_valid = (finished.state_map.is_complete()
            || self.ledger_mgr.uses_bonneville_only_state())
            && finished.tx_map.is_complete()
            && finished.state_map.root_hash() == header.account_hash
            && finished.tx_map.root_hash() == header.tx_hash;
        if !trees_valid {
            warn!(%hash, seq = header.ledger_seq, "refusing to store incomplete or mismatched acquired ledger");
            self.sync
                .complete_storage(hash, None, now_ms, &self.ledger_mgr, &self.overlay)
                .await;
            return;
        }

        match self.ledger_mgr.prepare_acquired_store(
            header.clone(),
            finished.state_map,
            finished.tx_map,
            finished.base,
        ) {
            Ok(prepared) => {
                let seq = header.ledger_seq;
                self.pending_store_hashes.insert(hash, seq);
                let sent = self.pending_store_queue.is_empty()
                    && self
                        .store_tx
                        .as_ref()
                        .is_some_and(|tx| tx.try_send((hash, seq, prepared)).is_ok());
                if !sent {
                    self.pending_store_hashes.remove(&hash);
                    warn!(%hash, seq, "ledger-writer channel full or closed; retrying acquired ledger later");
                    self.sync
                        .complete_storage(hash, None, now_ms, &self.ledger_mgr, &self.overlay)
                        .await;
                }
            }
            Err(e) => {
                warn!(%hash, seq = header.ledger_seq, error = %e, "failed to prepare acquired ledger for storage");
                self.sync
                    .complete_storage(hash, None, now_ms, &self.ledger_mgr, &self.overlay)
                    .await;
            }
        }
    }

    async fn drain_internal_completions(&mut self) {
        while let Ok(done) = self.close_rx.try_recv() {
            let started = Instant::now();
            self.handle_closed_ledger(done).await;
            self.record_handler_elapsed("close_commit", started);
        }
        while let Ok(done) = self.store_rx.try_recv() {
            let started = Instant::now();
            self.handle_stored_ledger(done).await;
            self.record_handler_elapsed("store", started);
        }
        while let Ok(compact_res) = self.compact_rx.try_recv() {
            self.handle_compaction_result(compact_res);
        }
    }

    fn handle_compaction_result(
        &mut self,
        compact_res: Result<Option<xrpl_bonneville::CompactStats>, ValidatorError>,
    ) {
        self.compaction_in_flight = false;
        let started = Instant::now();
        match compact_res {
            Ok(Some(stats)) => {
                self.publish_validated_tip_force();
                info!(
                    segments = stats.segments_compacted,
                    bytes_reclaimed = stats.bytes_reclaimed,
                    log_bytes_after = stats.log_bytes_after,
                    "Bonneville background compaction committed"
                );
            }
            Ok(None) => {}
            Err(e) => warn!(error = %e, "Bonneville background compaction failed"),
        }
        self.record_handler_elapsed("compact", started);
    }

    async fn handle_stored_ledger(
        &mut self,
        done: (
            StoreJobKind,
            Hash256,
            u32,
            Result<PersistedLedger, ValidatorError>,
        ),
    ) {
        let now_s = self.now_s();
        let now_ms = self.now_mono_ms();
        let (kind, done_hash, done_seq, result) = done;
        if kind == StoreJobKind::Closed {
            match result {
                Ok(persisted) => {
                    if let Err(e) = self.ledger_mgr.mark_closed_persisted(persisted.hash) {
                        warn!(hash = %persisted.hash, seq = persisted.header.ledger_seq, error = %e, "failed to finalize closed ledger persistence");
                    } else {
                        self.publish_validated_tip();
                    }
                }
                Err(e) => {
                    warn!(
                        hash = %done_hash,
                        seq = done_seq,
                        error = %e,
                        "off-loop closed ledger storage failed; preserving durability barrier"
                    );
                }
            }
            self.flush_store_queue();
            return;
        }
        let pending_seq = self.pending_store_hashes.remove(&done_hash);
        match result {
            Ok(persisted) => {
                let hash = persisted.hash;
                let header = persisted.header.clone();
                match self.ledger_mgr.finalize_acquired_store(persisted) {
                    Ok(()) => {
                        self.sync
                            .complete_storage(
                                hash,
                                Some(&header),
                                now_ms,
                                &self.ledger_mgr,
                                &self.overlay,
                            )
                            .await;
                        self.on_acquired_ledger_stored(header, now_s, now_ms).await;
                    }
                    Err(e) => {
                        warn!(%hash, seq = header.ledger_seq, error = %e, "failed to finalize stored ledger");
                        self.sync
                            .complete_storage(hash, None, now_ms, &self.ledger_mgr, &self.overlay)
                            .await;
                    }
                }
            }
            Err(e) => {
                let seq = pending_seq.unwrap_or(done_seq);
                warn!(hash = %done_hash, seq, error = %e, "off-loop ledger storage failed");
                self.sync
                    .complete_storage(done_hash, None, now_ms, &self.ledger_mgr, &self.overlay)
                    .await;
            }
        }
        self.flush_store_queue();
    }

    async fn on_acquired_ledger_stored(&mut self, hdr: LedgerHeader, now_s: u32, now_ms: u64) {
        let hdr_hash = hdr.hash256();
        if let Some(checkpoint) = self.bootstrap {
            if hdr_hash == checkpoint {
                if let Err(e) = self.finish_bootstrap(hdr).await {
                    warn!(error = %e, "could not install bootstrap ledger");
                }
            }
            return;
        }
        if !self.ledger_mgr.has_executable_ledger(&hdr_hash) {
            warn!(
                hash = %hdr_hash,
                seq = hdr.ledger_seq,
                "acquired ledger lacks executable local state; withholding from consensus"
            );
            return;
        }
        let actions = self.engine.on_ledger_acquired(now_s, now_ms, hdr);
        self.process_actions(actions).await;
    }

    pub(crate) fn admit_transaction(
        &mut self,
        id: Hash256,
        raw: &[u8],
        tx: &xrpl_codec::STObject,
        flags: ApplyFlags,
    ) -> Result<ApplyResult, TxEngineError> {
        let mut engine = TransactionEngine::new();
        if let Some(nid) = self.cfg.network_id {
            engine = engine.with_network_id(nid);
        }
        if self.tx_queue.escalated(&self.open_view, tx) && !is_pseudo_tx(tx) {
            // Cheap read-only queue eligibility preflight BEFORE `engine.probe()` so
            // underpriced replacement variants, per-account cap excess, oversized blobs,
            // and full-queue low-fee txs are rejected in microseconds without running
            // expensive preclaim/range-proof verification.
            if !flags.contains(ApplyFlags::FAIL_HARD) {
                self.tx_queue.refresh_fee_levels_if_changed(&self.open_view);
                if let Err(ter) =
                    self.tx_queue
                        .preflight_eligibility(&self.open_view, id, tx, raw.len())
                {
                    if !flags.contains(ApplyFlags::PREVERIFIED_SIG)
                        && !self.ledger_mgr.is_sig_verified(&id, self.open_view.rules())
                    {
                        let sig_ter = xrpl_tx_engine::check_preflight_signatures(
                            tx,
                            flags,
                            self.open_view.rules(),
                        );
                        if !sig_ter.is_tes_success() {
                            return Ok(ApplyResult {
                                ter: TER::TemBadSignature,
                                applied: false,
                                meta: None,
                                tx_id: id,
                            });
                        }
                        self.ledger_mgr
                            .record_verified_sig(id, self.open_view.rules());
                    }
                    return Ok(ApplyResult {
                        ter,
                        applied: false,
                        meta: None,
                        tx_id: id,
                    });
                }
            }
            // Check the normal fee floor, signature, balance and sequence on a disposable view.
            // A fee below the floor must not enter either queue.
            let probe = engine.probe(&mut self.open_view, tx, flags)?;
            if !probe.applied {
                return Ok(probe);
            }
            self.ledger_mgr
                .record_verified_sig(id, self.open_view.rules());
            let ter = if flags.contains(ApplyFlags::FAIL_HARD) {
                TER::TelInsufFeeP
            } else {
                let (ter, evicted) =
                    self.tx_queue
                        .enqueue_with_evicted(&self.open_view, id, tx, raw.to_vec());
                self.cleanup_evicted_tx_queue_ids(evicted);
                ter
            };
            return Ok(ApplyResult {
                ter,
                applied: false,
                meta: None,
                tx_id: id,
            });
        }
        // Preserve phase-dependent `probe()` during Processing/Accepted on Mainnet so
        // open_view is not mutated mid-close; in sub-second mode, apply speculatively across
        // Processing/Accepted so sequential same-account transactions arriving mid-close
        // advance `AccountRoot.Sequence` smoothly instead of bouncing on `terPRE_SEQ`.
        let result = if self.is_subsecond()
            || matches!(
                self.engine.phase(),
                ConsensusPhase::Open | ConsensusPhase::Establish
            ) {
            engine.apply(&mut self.open_view, tx, flags)?
        } else {
            engine.probe(&mut self.open_view, tx, flags)?
        };
        if (result.applied || result.ter.is_ter_retry()) && !is_pseudo_tx(tx) {
            self.ledger_mgr
                .record_verified_sig(id, self.open_view.rules());
        }
        if result.applied {
            self.bump_open_view_epoch();
            self.tx_queue.remove_applied(tx);
        }
        Ok(result)
    }

    async fn record_peer_bad_tx(&mut self, peer_id: PeerId, bad_count: u32) {
        if bad_count == 0 {
            return;
        }
        let now = Instant::now();
        if self.peer_bad_tx_strikes.len() > 1024 {
            self.peer_bad_tx_strikes
                .retain(|_, (ts, _)| now.duration_since(*ts) < BAD_TX_STRIKE_WINDOW);
        }
        let entry = self.peer_bad_tx_strikes.entry(peer_id).or_insert((now, 0));
        if now.duration_since(entry.0) >= BAD_TX_STRIKE_WINDOW {
            *entry = (now, 0);
        }
        entry.1 = entry.1.saturating_add(bad_count);
        let total = entry.1;
        if total >= BAD_TX_DISCONNECT_THRESHOLD {
            self.peer_bad_tx_strikes.remove(&peer_id);
            tracing::warn!(
                %peer_id,
                bad_tx_strikes = total,
                "disconnecting peer after repeated invalid/bad-signature transactions"
            );
            let _ = self.overlay.disconnect(peer_id).await;
        }
    }

    async fn handle_inbound_transaction(
        &mut self,
        from_peer: Option<PeerId>,
        tx_msg: TMTransaction,
    ) {
        if tx_msg.raw_transaction.len() > 1_048_576 {
            return;
        }
        let tx_id = tx_msg.transaction_id();
        if self.seen_txs.contains(&tx_id) || self.is_tel_can_not_queue_deduped(&tx_id) {
            return;
        }
        let Ok(tx_obj) = tx_msg.decode_stobject() else {
            if let Some(pid) = from_peer {
                self.record_peer_bad_tx(pid, 1).await;
            }
            return;
        };
        if is_pseudo_tx(&tx_obj) {
            if let Some(pid) = from_peer {
                self.record_peer_bad_tx(pid, 1).await;
            }
            return;
        }
        self.handle_inbound_transaction_decoded(from_peer, tx_id, tx_msg, tx_obj, ApplyFlags::NONE)
            .await;
    }

    async fn handle_inbound_transaction_decoded(
        &mut self,
        from_peer: Option<PeerId>,
        tx_id: Hash256,
        tx_msg: TMTransaction,
        tx_obj: xrpl_codec::STObject,
        apply_flags: ApplyFlags,
    ) {
        if self.seen_txs.contains(&tx_id) || self.is_tel_can_not_queue_deduped(&tx_id) {
            return;
        }
        let is_open = self.engine.phase() == ConsensusPhase::Open;
        let (acct, seq_proxy) = tx_account_seq(&tx_obj);
        if !self.can_insert_deferred_tx(&tx_id, tx_msg.raw_transaction.len()) {
            self.overlay.unmark_tx_seen(tx_id.0);
            return;
        }
        if !is_open && self.deferred_slots.contains_key(&(acct, seq_proxy)) {
            self.overlay.unmark_tx_seen(tx_id.0);
            return;
        }

        let outcome = self.admit_transaction(tx_id, &tx_msg.raw_transaction, &tx_obj, apply_flags);
        let applied_ter = match outcome {
            Ok(r) if r.ter == TER::TerQueued => return,
            Ok(r)
                if matches!(
                    r.ter,
                    TER::TelCanNotQueue | TER::TelCanNotQueueFull | TER::TelCanNotQueueFee
                ) =>
            {
                self.record_tel_can_not_queue_dedup(tx_id, Instant::now());
                return;
            }
            Ok(r) if r.applied => {
                self.remove_held_tx(&tx_id);
                r.ter
            }
            Ok(r) if r.ter.is_ter_retry() => {
                if !self.insert_held_tx_if_absent(tx_id, tx_msg.raw_transaction, 6) {
                    self.overlay.unmark_tx_seen(tx_id.0);
                }
                return;
            }
            Ok(r)
                if matches!(
                    r.ter,
                    TER::TemInvalid | TER::TemBadSignature | TER::TemBadSigner | TER::TemMalformed
                ) =>
            {
                if let Some(pid) = from_peer {
                    self.record_peer_bad_tx(pid, 1).await;
                }
                return;
            }
            _ => return,
        };
        self.seen_txs.insert(tx_id);
        self.ledger_mgr
            .cache_tx_leaf(tx_id, &tx_msg.raw_transaction);
        if !self.insert_deferred_tx(tx_id, tx_msg.raw_transaction.clone(), acct, seq_proxy) {
            self.seen_txs.remove(&tx_id);
            self.overlay.unmark_tx_seen(tx_id.0);
            return;
        }
        self.emit_proposed_tx_event(tx_id, &tx_obj, acct, applied_ter.token());
        let raw_len = tx_msg.raw_transaction.len();
        if self.should_admit_into_current_open_round()
            && self.try_consume_open_round_local_rpc_budget(from_peer.is_none(), raw_len)
        {
            let _ = self.engine.submit_open_tx(tx_msg.raw_transaction.clone());
        }

        let relay = TMTransaction {
            raw_transaction: tx_msg.raw_transaction,
            status: TransactionStatus::TsCurrent,
            receive_timestamp: Some(u64::from(self.now_s())),
            deferred: Some(false),
        };
        let sent = if from_peer.is_some() {
            self.overlay.relay_transaction(from_peer, relay).await
        } else {
            self.overlay.broadcast_transaction(relay).await
        };
        self.inc_tx("mtTRANSACTION", sent as u64);
    }

    pub(crate) fn emit_proposed_tx_event(
        &self,
        tx_id: Hash256,
        tx_obj: &xrpl_codec::STObject,
        acct: AccountId,
        engine_result: &str,
    ) {
        if self.ws_streams.proposed_tx_tx.receiver_count() == 0 {
            return;
        }
        let ledger_current_index = self.open_view.seq();
        if let Some(work_tx) = &self.ws_proposed_tx_work_tx {
            if let Ok(permit) = work_tx.try_reserve() {
                permit.send(WsProposedTxWorkItem {
                    tx_id,
                    tx_obj: tx_obj.clone(),
                    acct,
                    engine_result: engine_result.to_owned(),
                    ledger_current_index,
                });
            }
            return;
        }
        format_and_send_proposed_tx(
            &self.ws_streams,
            tx_id,
            tx_obj,
            acct,
            engine_result,
            ledger_current_index,
        );
    }

    pub(crate) fn has_deferred_slot(&self, acct: AccountId, seq_proxy: SeqProxy) -> bool {
        self.deferred_slots.contains_key(&(acct, seq_proxy))
    }

    pub(crate) fn is_subsecond(&self) -> bool {
        is_subsecond_parms(self.engine.parms())
    }

    pub(crate) fn effective_max_open_txs(&self) -> usize {
        if self.is_subsecond() {
            SUBSECOND_MAX_OPEN_TXS
        } else {
            MAX_OPEN_TXS
        }
    }

    pub(crate) fn effective_max_tx_pool_bytes(&self) -> usize {
        if self.is_subsecond() {
            SUBSECOND_MAX_TX_POOL_BYTES
        } else {
            MAX_TX_POOL_BYTES
        }
    }

    pub(crate) fn can_insert_deferred_tx(&self, tx_id: &Hash256, raw_len: usize) -> bool {
        let max_open = self.effective_max_open_txs();
        let max_bytes = self.effective_max_tx_pool_bytes();
        if let Some(existing) = self.deferred_txs.get(tx_id) {
            self.deferred_txs_bytes
                .saturating_sub(existing.raw_tx.len())
                .saturating_add(raw_len)
                <= max_bytes
        } else {
            self.deferred_txs.len() < max_open
                && self.deferred_txs_bytes.saturating_add(raw_len) <= max_bytes
        }
    }

    /// Returns `true` if a newly received transaction should be admitted into the
    /// currently closing round's `tx_set`, or `false` if it should wait in
    /// `deferred_txs` for the next open ledger (pre-close tx cutover buffer).
    pub(crate) fn should_admit_into_current_open_round(&self) -> bool {
        self.engine
            .should_admit_open_tx_with_cutover(self.now_mono_ms(), self.effective_tx_cutover_ms)
    }

    /// Returns `true` in sub-second mode when a local-RPC submission would need to be paced
    /// into `deferred_txs` AND adding it would exceed `SUBSECOND_MAX_PACED_BACKLOG_BYTES`
    /// (the bounded drain capacity within the paced TTL window), so RPC callers receive a
    /// retryable `telLOCAL_ERROR` rather than silent expiration.
    pub(crate) fn subsecond_paced_backlog_full(
        &self,
        admit_current_round: bool,
        raw_len: usize,
    ) -> bool {
        if !self.is_subsecond() {
            return false;
        }
        let used = self.open_round_local_rpc_admitted_bytes;
        let would_pace = !admit_current_round
            || (used != 0
                && used.saturating_add(raw_len) > SUBSECOND_OPEN_ROUND_LOCAL_RPC_MAX_BYTES);
        would_pace
            && self.paced_deferred_txs_bytes.saturating_add(raw_len)
                > SUBSECOND_MAX_PACED_BACKLOG_BYTES
    }

    /// In sub-second mode, caps local RPC-originated bytes admitted into a single open round
    /// (`SUBSECOND_OPEN_ROUND_LOCAL_RPC_MAX_BYTES`) so large bursts (such as 3.8 KiB ML-DSA-44
    /// PQ transactions) are paced across consecutive open rounds and broadcast as each batch is
    /// admitted instead of triggering tx-set disputes. Always admits the first transaction of an
    /// empty round so oversized single transactions still make progress. Traditional Mainnet
    /// (`!is_subsecond()`) and P2P-relayed txs are unaffected.
    pub(crate) fn try_consume_open_round_local_rpc_budget(
        &mut self,
        is_local_rpc: bool,
        raw_len: usize,
    ) -> bool {
        if !is_local_rpc || !self.is_subsecond() {
            return true;
        }
        let used = self.open_round_local_rpc_admitted_bytes;
        let next = used.saturating_add(raw_len);
        if used != 0 && next > SUBSECOND_OPEN_ROUND_LOCAL_RPC_MAX_BYTES {
            // Latch closed for the remainder of this open round so smaller subsequent
            // transactions cannot overtake an earlier deferred transaction.
            self.open_round_local_rpc_admitted_bytes = usize::MAX;
            return false;
        }
        self.open_round_local_rpc_admitted_bytes = next;
        true
    }

    pub(crate) fn insert_deferred_tx(
        &mut self,
        tx_id: Hash256,
        raw_tx: Vec<u8>,
        acct: AccountId,
        seq_proxy: SeqProxy,
    ) -> bool {
        self.insert_deferred_tx_with_origin(tx_id, raw_tx, acct, seq_proxy, false, false)
    }

    pub(crate) fn insert_deferred_tx_with_pacing(
        &mut self,
        tx_id: Hash256,
        raw_tx: Vec<u8>,
        acct: AccountId,
        seq_proxy: SeqProxy,
        needs_initial_broadcast: bool,
    ) -> bool {
        self.insert_deferred_tx_with_origin(
            tx_id,
            raw_tx,
            acct,
            seq_proxy,
            true,
            needs_initial_broadcast,
        )
    }

    fn insert_deferred_tx_with_origin(
        &mut self,
        tx_id: Hash256,
        raw_tx: Vec<u8>,
        acct: AccountId,
        seq_proxy: SeqProxy,
        is_local_rpc: bool,
        needs_initial_broadcast: bool,
    ) -> bool {
        if self.last_open_view_seq.is_none() {
            self.last_open_view_seq = Some(self.ledger_mgr.lcl().0);
        }
        let admitted_epoch = self.lcl_advance_epoch;
        let rebroadcasted = self.rebroadcasted_txs.contains(&tx_id);
        self.insert_deferred_tx_entry(
            tx_id,
            DeferredTxEntry {
                raw_tx,
                acct,
                seq_proxy,
                admitted_epoch,
                rebroadcasted,
                is_local_rpc,
                needs_initial_broadcast,
            },
        )
    }

    fn insert_deferred_tx_entry(&mut self, tx_id: Hash256, entry: DeferredTxEntry) -> bool {
        let new_len = entry.raw_tx.len();
        if !self.can_insert_deferred_tx(&tx_id, new_len) {
            return false;
        }
        let (acct, seq_proxy) = (entry.acct, entry.seq_proxy);
        let new_paced_len = if entry.needs_initial_broadcast {
            new_len
        } else {
            0
        };
        if let Some(old) = self.deferred_txs.insert(tx_id, entry) {
            self.deferred_txs_bytes = self.deferred_txs_bytes.saturating_sub(old.raw_tx.len());
            if old.needs_initial_broadcast {
                self.paced_deferred_txs_bytes = self
                    .paced_deferred_txs_bytes
                    .saturating_sub(old.raw_tx.len());
            }
            self.dec_deferred_slot(old.acct, old.seq_proxy);
        }
        self.deferred_txs_bytes = self.deferred_txs_bytes.saturating_add(new_len);
        self.paced_deferred_txs_bytes = self.paced_deferred_txs_bytes.saturating_add(new_paced_len);
        *self.deferred_slots.entry((acct, seq_proxy)).or_insert(0) += 1;
        true
    }

    pub(crate) fn remove_deferred_tx(&mut self, tx_id: &Hash256) -> Option<DeferredTxEntry> {
        let removed = self.deferred_txs.remove(tx_id)?;
        self.deferred_txs_bytes = self.deferred_txs_bytes.saturating_sub(removed.raw_tx.len());
        if removed.needs_initial_broadcast {
            self.paced_deferred_txs_bytes = self
                .paced_deferred_txs_bytes
                .saturating_sub(removed.raw_tx.len());
        }
        self.dec_deferred_slot(removed.acct, removed.seq_proxy);
        Some(removed)
    }

    #[allow(dead_code)]
    pub(crate) fn clear_deferred_txs(&mut self) {
        self.deferred_txs.clear();
        self.deferred_txs_bytes = 0;
        self.paced_deferred_txs_bytes = 0;
        self.deferred_slots.clear();
    }

    fn take_deferred_txs(&mut self) -> BTreeMap<Hash256, DeferredTxEntry> {
        self.deferred_txs_bytes = 0;
        self.paced_deferred_txs_bytes = 0;
        self.deferred_slots.clear();
        std::mem::take(&mut self.deferred_txs)
    }

    pub(crate) fn can_insert_held_tx(&self, tx_id: &Hash256, raw_len: usize) -> bool {
        let max_open = self.effective_max_open_txs();
        let max_bytes = self.effective_max_tx_pool_bytes();
        if let Some((existing, _)) = self.held_txs.get(tx_id) {
            self.held_txs_bytes
                .saturating_sub(existing.len())
                .saturating_add(raw_len)
                <= max_bytes
        } else {
            self.held_txs.len() < max_open
                && self.held_txs_bytes.saturating_add(raw_len) <= max_bytes
        }
    }

    pub(crate) fn insert_held_tx(&mut self, tx_id: Hash256, raw_tx: Vec<u8>, ttl: u8) -> bool {
        let acct = xrpl_codec::deserialize(&raw_tx)
            .ok()
            .and_then(|o| o.get_account(&sf::ACCOUNT));
        self.insert_held_tx_for_account(tx_id, raw_tx, ttl, acct)
    }

    fn insert_held_tx_for_account(
        &mut self,
        tx_id: Hash256,
        raw_tx: Vec<u8>,
        ttl: u8,
        acct: Option<AccountId>,
    ) -> bool {
        let new_len = raw_tx.len();
        if !self.can_insert_held_tx(&tx_id, new_len) {
            return false;
        }
        let existing_acct = self.held_tx_accounts.get(&tx_id).copied();
        if let Some(a) = acct {
            if existing_acct != Some(a)
                && self.held_per_account.get(&a).copied().unwrap_or(0) >= MAX_HELD_TXS_PER_ACCOUNT
            {
                return false;
            }
        }
        if let Some((old, _)) = self.held_txs.insert(tx_id, (raw_tx, ttl)) {
            self.held_txs_bytes = self.held_txs_bytes.saturating_sub(old.len());
            if let Some(old_acct) = self.held_tx_accounts.remove(&tx_id) {
                self.dec_held_account(old_acct);
            }
        }
        self.held_txs_bytes = self.held_txs_bytes.saturating_add(new_len);
        if let Some(a) = acct {
            self.held_tx_accounts.insert(tx_id, a);
            *self.held_per_account.entry(a).or_insert(0) += 1;
        }
        true
    }

    pub(crate) fn insert_held_tx_if_absent(
        &mut self,
        tx_id: Hash256,
        raw_tx: Vec<u8>,
        ttl: u8,
    ) -> bool {
        if self.held_txs.contains_key(&tx_id) {
            return true;
        }
        self.insert_held_tx(tx_id, raw_tx, ttl)
    }

    pub(crate) fn remove_held_tx(&mut self, tx_id: &Hash256) -> Option<(Vec<u8>, u8)> {
        let removed = self.held_txs.remove(tx_id)?;
        self.held_txs_bytes = self.held_txs_bytes.saturating_sub(removed.0.len());
        if let Some(acct) = self.held_tx_accounts.remove(tx_id) {
            self.dec_held_account(acct);
        }
        Some(removed)
    }

    #[allow(dead_code)]
    pub(crate) fn clear_held_txs(&mut self) {
        self.held_txs.clear();
        self.held_txs_bytes = 0;
        self.held_tx_accounts.clear();
        self.held_per_account.clear();
    }

    fn take_held_txs(&mut self) -> BTreeMap<Hash256, (Vec<u8>, u8)> {
        self.held_txs_bytes = 0;
        self.held_tx_accounts.clear();
        self.held_per_account.clear();
        std::mem::take(&mut self.held_txs)
    }

    fn dec_held_account(&mut self, acct: AccountId) {
        if let std::collections::hash_map::Entry::Occupied(mut e) =
            self.held_per_account.entry(acct)
        {
            if *e.get() <= 1 {
                e.remove();
            } else {
                *e.get_mut() -= 1;
            }
        }
    }

    fn dec_deferred_slot(&mut self, acct: AccountId, seq_proxy: SeqProxy) {
        if let std::collections::hash_map::Entry::Occupied(mut e) =
            self.deferred_slots.entry((acct, seq_proxy))
        {
            if *e.get() <= 1 {
                e.remove();
            } else {
                *e.get_mut() -= 1;
            }
        }
    }

    async fn process_actions(&mut self, actions: Vec<ConsensusAction>) {
        self.process_actions_from(actions, None).await;
    }

    async fn process_actions_from(
        &mut self,
        actions: Vec<ConsensusAction>,
        origin_peer: Option<PeerId>,
    ) {
        let mut queue: Vec<ConsensusAction> = actions;
        let mut idx = 0;

        while idx < queue.len() {
            let action = queue[idx].clone();
            idx += 1;

            let now_s = self.now_s();
            let now_ms = self.now_mono_ms();

            match action {
                ConsensusAction::ShareTxSet(tx_set) => {
                    let id = tx_set.id();
                    self.ledger_mgr.insert_tx_set(tx_set);
                    self.ledger_mgr.pin_tx_set(id);
                }
                ConsensusAction::AcquireTxSet(hash) => {
                    if hash.is_zero() {
                        let sub = self.engine.got_tx_set(now_s, TxSet::new());
                        queue.extend(sub);
                    } else if let Some(cached) = self.ledger_mgr.get_tx_set_cached(&hash) {
                        let sub = self.engine.got_tx_set(now_s, cached);
                        queue.extend(sub);
                    } else {
                        self.sync
                            .start_acquire_tx_set_with_peer(
                                hash,
                                origin_peer,
                                now_ms,
                                &self.overlay,
                            )
                            .await;
                    }
                }
                ConsensusAction::BroadcastProposal(pp) => {
                    let sup_id = pp.suppression_id();
                    if !self.seen_proposals.insert(sup_id) {
                        continue;
                    }
                    let tm_prop = TMProposeSet {
                        propose_seq: pp.proposal.propose_seq,
                        current_tx_hash: pp.proposal.position,
                        node_pub_key: pp.public_key.as_bytes().to_vec(),
                        close_time: pp.proposal.close_time,
                        signature: pp.signature,
                        previous_ledger: pp.proposal.prev_ledger,
                        checked_signature: Some(true),
                        added_transactions: Vec::new(),
                        removed_transactions: Vec::new(),
                        hops: Some(0),
                        sig_preverified: false,
                    };
                    let sent = self.overlay.broadcast_proposal(tm_prop).await;
                    self.inc_tx("mtPROPOSE_LEDGER", sent as u64);
                }
                ConsensusAction::RelayProposal(pp) => {
                    let sup_id = pp.suppression_id();
                    if self.relayed_proposals.contains(&sup_id) {
                        continue;
                    }
                    let tm_prop = TMProposeSet {
                        propose_seq: pp.proposal.propose_seq,
                        current_tx_hash: pp.proposal.position,
                        node_pub_key: pp.public_key.as_bytes().to_vec(),
                        close_time: pp.proposal.close_time,
                        signature: pp.signature,
                        previous_ledger: pp.proposal.prev_ledger,
                        checked_signature: Some(true),
                        added_transactions: Vec::new(),
                        removed_transactions: Vec::new(),
                        hops: Some(0),
                        sig_preverified: false,
                    };
                    let sent = if let Some(pid) = origin_peer {
                        self.overlay
                            .broadcast_except(pid, &PeerMessage::ProposeSet(tm_prop))
                            .await
                    } else {
                        self.overlay.broadcast_proposal(tm_prop).await
                    };
                    if sent > 0 {
                        self.relayed_proposals.insert(sup_id);
                    }
                    self.inc_tx("mtPROPOSE_LEDGER", sent as u64);
                }
                ConsensusAction::ShareDisputedTx { tx_id, raw_tx } => {
                    if !self.seen_txs.insert(tx_id) {
                        continue;
                    }
                    let sent = self
                        .overlay
                        .relay_transaction(
                            origin_peer,
                            TMTransaction {
                                raw_transaction: raw_tx,
                                status: TransactionStatus::TsCurrent,
                                receive_timestamp: Some(u64::from(now_s)),
                                deferred: Some(false),
                            },
                        )
                        .await;
                    self.inc_tx("mtTRANSACTION", sent as u64);
                }
                ConsensusAction::CloseLedger(req) => {
                    let close_started = Instant::now();
                    if let Some(close_tx) = self.close_tx.clone() {
                        if self.close_in_flight {
                            warn!(
                                parent_seq = req.parent_header.ledger_seq,
                                "ignoring duplicate CloseLedger while an off-loop close is already in flight"
                            );
                            continue;
                        }
                        match self.ledger_mgr.prepare_close_ledger(req) {
                            Ok(job) => {
                                self.close_in_flight = true;
                                tokio::task::spawn_blocking(move || {
                                    let (req, result) = job.execute();
                                    let _ = close_tx.blocking_send(CompletedLedgerClose {
                                        started: close_started,
                                        req: Some(req),
                                        result,
                                    });
                                });
                            }
                            Err(e) => {
                                self.finish_closed_ledger(
                                    CompletedLedgerClose {
                                        started: close_started,
                                        req: None,
                                        result: Err(e),
                                    },
                                    &mut queue,
                                )
                                .await;
                            }
                        }
                    } else {
                        let completed = match self.ledger_mgr.prepare_close_ledger(req) {
                            Ok(job) => {
                                let (req, result) = job.execute();
                                CompletedLedgerClose {
                                    started: close_started,
                                    req: Some(req),
                                    result,
                                }
                            }
                            Err(e) => CompletedLedgerClose {
                                started: close_started,
                                req: None,
                                result: Err(e),
                            },
                        };
                        self.finish_closed_ledger(completed, &mut queue).await;
                    }
                }
                ConsensusAction::BroadcastValidation(val) => {
                    self.emit_self_validation(val, &mut queue).await;
                }
                ConsensusAction::RelayValidation(val) => {
                    self.broadcast_validation_event(&val);
                    let tm_val = TMValidation {
                        validation: val.raw_bytes,
                        checked_signature: Some(true),
                        hops: Some(0),
                        sig_preverified: false,
                    };
                    let sent = if let Some(pid) = origin_peer {
                        self.overlay
                            .broadcast_except(pid, &PeerMessage::Validation(tm_val))
                            .await
                    } else {
                        self.overlay.broadcast_validation(tm_val).await
                    };
                    self.inc_tx("mtVALIDATION", sent as u64);
                }
                ConsensusAction::LedgerValidated {
                    ledger_hash,
                    ledger_seq,
                } => {
                    match self
                        .ledger_mgr
                        .mark_validated_deferred_io(ledger_hash, ledger_seq)
                    {
                        Ok(Some(pending)) => {
                            if let Ok(mut guard) = self.validated_tip_slot.0.lock() {
                                guard.0 = Some(pending);
                                self.validated_tip_slot.1.notify_one();
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            warn!(error = %e, %ledger_hash, ledger_seq, "mark_validated failed");
                            continue;
                        }
                    }
                    if let Some((header, tx_map)) =
                        self.ledger_mgr.get_cached_header_and_tx_map(&ledger_hash)
                    {
                        let cache = Arc::clone(&self.recent_tx_cache);
                        tokio::task::spawn_blocking(move || {
                            cache.insert_if_absent(ledger_hash, header, tx_map);
                        });
                    }
                    self.enqueue_validated_ledgers_for_ws(ledger_hash, ledger_seq);
                    self.publish_validated_tip();
                    if let Some(header) = self.ledger_mgr.get_header(&ledger_hash) {
                        self.sync
                            .backfill_missing_ancestors(
                                &header,
                                now_ms,
                                &self.ledger_mgr,
                                &self.overlay,
                            )
                            .await;
                        if self.engine.phase() == ConsensusPhase::Accepted {
                            let pseudo_txs = self.build_flag_pseudo_txs_for(&header);
                            let next_actions = self.engine.start_round_with_pseudo_txs(
                                now_s,
                                now_ms,
                                ledger_hash,
                                header.clone(),
                                &[],
                                self.proposing,
                                pseudo_txs,
                            );
                            queue.extend(next_actions);
                            self.apply_lcl_transition(&header, false).await;
                        }
                    }
                }
                ConsensusAction::AcquireLedger {
                    ledger_hash,
                    ledger_seq,
                } => {
                    if self.ledger_mgr.has_executable_ledger(&ledger_hash) {
                        if let Some(header) = self.ledger_mgr.get_header(&ledger_hash) {
                            let sub = self.engine.on_ledger_acquired(now_s, now_ms, header);
                            queue.extend(sub);
                        }
                    } else {
                        self.sync
                            .start_acquire_ledger(
                                ledger_hash,
                                ledger_seq,
                                now_ms,
                                &self.ledger_mgr,
                                &self.overlay,
                            )
                            .await;
                    }
                }
                ConsensusAction::SwitchedLedger(hdr) => {
                    self.apply_lcl_transition(&hdr, true).await;
                }
                ConsensusAction::ModeChanged { after, .. } => {
                    if after == ConsensusMode::WrongLedger {
                        self.wrong_ledger_switches_total =
                            self.wrong_ledger_switches_total.saturating_add(1);
                    }
                }
            }
        }
        self.sync_round_phase_timer();
        self.maybe_broadcast_consensus_phase();
    }

    async fn handle_closed_ledger(&mut self, done: CompletedLedgerClose) {
        self.close_in_flight = false;
        let mut queue = Vec::new();
        self.finish_closed_ledger(done, &mut queue).await;
        if !queue.is_empty() {
            self.process_actions(queue).await;
        } else {
            self.sync_round_phase_timer();
            self.maybe_broadcast_consensus_phase();
        }
    }

    /// Persists the anti-double-sign guard (`last_validation.dat`) and immediately flushes
    /// our signed `TMValidation` onto the high-priority `TCP_NODELAY` outbound overlay lane.
    async fn emit_self_validation(
        &mut self,
        val: SignedValidation,
        queue: &mut Vec<ConsensusAction>,
    ) {
        if let Err(e) = persist_last_signed_validation(
            &self.cfg.resolved_node_db_path,
            val.ledger_seq,
            val.signing_time,
        ) {
            error!(
                seq = val.ledger_seq,
                error = %e,
                "CRITICAL: failed to persist last_validation.dat before broadcast; aborting validation broadcast and disabling proposing"
            );
            self.proposing = false;
            queue.extend(self.engine.disable_proposing());
            return;
        }
        let tm_val = TMValidation {
            validation: val.raw_bytes.clone(),
            checked_signature: Some(true),
            hops: Some(0),
            sig_preverified: false,
        };
        self.record_validation_arrival(&val, true);
        self.broadcast_validation_event(&val);
        self.seen_validations.insert(tm_val.key());
        self.last_self_validation = Some(val);
        let sent = self.overlay.broadcast_validation(tm_val).await;
        self.inc_tx("mtVALIDATION", sent as u64);
    }

    fn broadcast_validation_event(&self, val: &SignedValidation) {
        if self.ws_streams.validation_tx.receiver_count() == 0 {
            return;
        }
        let master_key = self
            .validator_list
            .resolve_master_key(&val.signer_pub_key)
            .filter(|m| *m != val.signer_pub_key);
        let text = format_validation_received_json(val, master_key.as_ref(), self.cfg.network_id);
        let _ = self.ws_streams.validation_tx.send(Arc::new(text));
    }

    /// Signals a WebSocket validated-transaction stream gap strictly in-order behind any
    /// already-queued ledgers in `ws_tx_work_tx` so reconnecting or newly subscribing clients
    /// never miss a skipped ledger between queued items.
    fn signal_ws_tx_gap(&self) {
        if let Some(work_tx) = &self.ws_tx_work_tx {
            match work_tx.try_send(WsTxWorkItem::Gap) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let gen = self
                        .ws_tx_gen
                        .fetch_add(1, Ordering::AcqRel)
                        .wrapping_add(1)
                        .max(1);
                    self.ws_tx_pending_gap.store(gen, Ordering::Release);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    let _ = self
                        .ws_streams
                        .validated_tx_tx
                        .send(ValidatedTxStreamItem::Gap);
                }
            }
        } else {
            let _ = self
                .ws_streams
                .validated_tx_tx
                .send(ValidatedTxStreamItem::Gap);
        }
    }

    /// Queues newly validated ledgers (including any skipped ancestors validated via jump)
    /// onto the off-loop WebSocket broadcast worker. If a ledger is uncached or the worker
    /// queue is full, signals [`ValidatedTxStreamItem::Gap`] in-order so subscribers
    /// disconnect and resync rather than silently missing validated transactions.
    fn enqueue_validated_ledgers_for_ws(&mut self, tip_hash: Hash256, tip_seq: u32) {
        let prev_seq = self.last_ws_streamed_validated_seq;
        if tip_seq <= prev_seq {
            return;
        }
        self.last_ws_streamed_validated_seq = tip_seq;
        if self.ws_streams.validated_tx_tx.receiver_count() == 0 {
            if let Some(tx) = &self.ws_tx_work_tx {
                let gen = self
                    .ws_tx_gen
                    .fetch_add(1, Ordering::AcqRel)
                    .wrapping_add(1)
                    .max(1);
                let _ = tx.try_send(WsTxWorkItem::Idle(gen));
            }
            return;
        }
        if self.ws_tx_work_tx.is_none() {
            self.signal_ws_tx_gap();
            return;
        }
        let start_seq = if prev_seq > 0 {
            prev_seq.saturating_add(1)
        } else {
            tip_seq
        };
        // Bound catch-up walk so a huge jump signals Gap immediately instead of stalling.
        if tip_seq.saturating_sub(start_seq) >= 8 {
            warn!(
                start_seq,
                tip_seq, "WS validated-tx stream jump exceeds worker queue capacity; signaling gap"
            );
            self.signal_ws_tx_gap();
            return;
        }
        let mut to_queue = Vec::with_capacity((tip_seq - start_seq + 1) as usize);
        for seq in start_seq..=tip_seq {
            let hash_opt = if seq == tip_seq {
                Some(tip_hash)
            } else {
                self.ledger_mgr.hash_for_seq(seq)
            };
            let Some(h) = hash_opt else {
                warn!(seq, "WS validated-tx ancestor hash missing; signaling gap");
                self.signal_ws_tx_gap();
                return;
            };
            let Some((header, tx_map)) = self.ledger_mgr.get_cached_header_and_tx_map(&h) else {
                warn!(seq, %h, "WS validated-tx map not cached; signaling gap");
                self.signal_ws_tx_gap();
                return;
            };
            if !header.validated {
                warn!(seq, %h, "WS validated-tx ancestor is not validated; signaling gap");
                self.signal_ws_tx_gap();
                return;
            }
            to_queue.push((h, seq, header.close_time, tx_map));
        }
        let network_id = self.cfg.network_id.unwrap_or(0);
        for (h, seq, close_time, tx_map) in to_queue {
            let send_res = self
                .ws_tx_work_tx
                .as_ref()
                .expect("checked ws_tx_work_tx is Some")
                .try_send(WsTxWorkItem::Ledger(
                    h,
                    seq,
                    Arc::new(tx_map),
                    close_time,
                    network_id,
                ));
            if send_res.is_err() {
                warn!(seq, %h, "WS validated-tx worker queue full; signaling gap");
                self.signal_ws_tx_gap();
                return;
            }
        }
    }

    fn maybe_broadcast_consensus_phase(&mut self) {
        let phase_str = match self.engine.phase() {
            ConsensusPhase::Open => "open",
            ConsensusPhase::Establish => "establish",
            ConsensusPhase::Accepted | ConsensusPhase::Processing => "accepted",
        };
        if phase_str == self.last_broadcast_phase_str {
            return;
        }
        self.last_broadcast_phase_str = phase_str;
        if self.ws_streams.consensus_phase_tx.receiver_count() == 0 {
            return;
        }
        let ev = serde_json::json!({
            "type": "consensusPhase",
            "consensus": phase_str,
        });
        if let Ok(text) = serde_json::to_string(&ev) {
            let _ = self.ws_streams.consensus_phase_tx.send(Arc::new(text));
        }
    }

    /// Dispatches closed-ledger NodeStore/Bonneville persistence to `ledger-writer` (or runs
    /// synchronously when no background writer is configured). `durable_validated_seq` /
    /// `validated_durable_lag_ledgers` only advance once `mark_closed_persisted` runs.
    fn dispatch_closed_ledger_persist(
        &mut self,
        closed_hash: Hash256,
        closed_seq: u32,
        job: PreparedLedgerStore,
    ) {
        if let Some(tx) = self.store_tx.as_ref() {
            if self.pending_store_queue.is_empty() {
                match tx.try_send((closed_hash, closed_seq, job)) {
                    Ok(()) => {}
                    Err(std::sync::mpsc::TrySendError::Full(item)) => {
                        if self.pending_store_queue.len() < MAX_PENDING_STORE_QUEUE {
                            self.pending_store_queue.push_back(item);
                        } else {
                            warn!(
                                hash = %closed_hash,
                                seq = closed_seq,
                                "pending store queue saturated; dropping closed persist job without advancing durability barrier"
                            );
                        }
                    }
                    Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                        warn!(
                            hash = %closed_hash,
                            seq = closed_seq,
                            "ledger-writer channel disconnected; preserving durability barrier"
                        );
                    }
                }
            } else if self.pending_store_queue.len() < MAX_PENDING_STORE_QUEUE {
                self.pending_store_queue
                    .push_back((closed_hash, closed_seq, job));
            } else {
                warn!(
                    hash = %closed_hash,
                    seq = closed_seq,
                    "pending store queue saturated; dropping closed persist job without advancing durability barrier"
                );
            }
        } else {
            match job.persist() {
                Ok(persisted) => {
                    if let Err(e) = self.ledger_mgr.mark_closed_persisted(persisted.hash) {
                        warn!(
                            hash = %persisted.hash,
                            seq = persisted.header.ledger_seq,
                            error = %e,
                            "failed to finalize closed ledger persistence"
                        );
                    }
                }
                Err(e) => {
                    warn!(
                        hash = %closed_hash,
                        seq = closed_seq,
                        error = %e,
                        "synchronous closed ledger storage failed; preserving durability barrier"
                    );
                }
            }
        }
    }

    async fn finish_closed_ledger(
        &mut self,
        done: CompletedLedgerClose,
        queue: &mut Vec<ConsensusAction>,
    ) {
        if self.engine.phase() != ConsensusPhase::Processing {
            warn!(
                phase = %self.engine.phase(),
                "ignoring stale off-loop ledger close; consensus phase moved on"
            );
            return;
        }
        let now_s = self.now_s();
        let now_ms = self.now_mono_ms();
        // (a) Finalize canonical ledger header and caches in RAM without blocking on disk I/O.
        let close_res = done
            .result
            .and_then(|executed| self.ledger_mgr.commit_closed_ledger(executed));
        self.last_close_ledger_ms =
            u64::try_from(done.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        match close_res {
            Ok((outcome, prepared)) => {
                self.reset_open_view_epoch();
                let closed = outcome.header;
                for tx_id in &outcome.applied_txs {
                    self.remove_deferred_tx(tx_id);
                    self.remove_held_tx(tx_id);
                }
                for tx_id in &outcome.failed_txs {
                    self.remove_deferred_tx(tx_id);
                    self.remove_held_tx(tx_id);
                }
                for tx_id in &outcome.retried_txs {
                    let removed_deferred = self.remove_deferred_tx(tx_id).map(|e| e.raw_tx);
                    if !self.held_txs.contains_key(tx_id) {
                        if let Some(raw_tx) = removed_deferred.or_else(|| {
                            done.req
                                .as_ref()
                                .and_then(|req| req.tx_set.get(tx_id).map(|s| s.to_vec()))
                        }) {
                            if !self.insert_held_tx(*tx_id, raw_tx, 6) {
                                self.cleanup_evicted_tx_queue_ids([*tx_id]);
                            }
                        }
                    }
                }
                let closed_hash = closed.hash256();
                let closed_seq = closed.ledger_seq;
                self.sync.on_ledger_locally_available(closed_hash);
                let tx_set_len = done.req.as_ref().map_or(0, |req| req.ordered_txs.len());
                let (preverify_ms, exec_ms, encode_ms, bonn_ms) =
                    self.ledger_mgr.last_close_phase_ms();
                info!(
                    seq = closed_seq,
                    hash = %closed_hash,
                    tx_set_len,
                    applied = outcome.applied_txs.len(),
                    failed = outcome.failed_txs.len(),
                    retried = outcome.retried_txs.len(),
                    close_time = closed.close_time,
                    close_ms = self.last_close_ledger_ms,
                    preverify_ms,
                    exec_ms,
                    encode_ms,
                    bonn_ms,
                    "closed ledger"
                );
                if xrpl_tx_engine::is_flag_ledger(closed_seq) {
                    self.update_negative_unl_for(&closed);
                }
                self.sync.clear_pending_tx_sets();

                // (b) Sign and immediately enqueue `TMValidation` on the high-priority `TCP_NODELAY`
                // outbound lane BEFORE disk persistence (`PreparedLedgerStore::persist`) and
                // BEFORE `TMStatusChange` / next-round bookkeeping.
                let closed_ok = match self.engine.on_ledger_closed_with_amendments(
                    now_s,
                    now_ms,
                    closed.clone(),
                    outcome.validation_amendments,
                ) {
                    Ok(post) => {
                        for action in post {
                            match action {
                                ConsensusAction::BroadcastValidation(val) => {
                                    self.emit_self_validation(val, queue).await;
                                }
                                other => queue.push(other),
                            }
                        }
                        true
                    }
                    Err(e) => {
                        warn!(error = %e, "on_ledger_closed error");
                        false
                    }
                };

                // (c) Dispatch / execute disk persistence AFTER `TMValidation` is enqueued;
                // `durable_validated_seq` / `validated_durable_lag_ledgers` only advance once
                // `mark_closed_persisted` runs after persistence succeeds.
                if let Some(job) = prepared {
                    self.dispatch_closed_ledger_persist(closed_hash, closed_seq, job);
                }

                let (first_seq, last_seq) = self.ledger_mgr.validated_seq_bounds();
                self.overlay
                    .update_local_ledger(
                        Some(closed_hash),
                        Some(Hash256(closed.parent_hash)),
                        Some(closed_seq),
                    )
                    .await;
                let status = build_status_change(
                    self.is_actively_proposing(),
                    NodeEvent::NeAcceptedLedger,
                    &closed,
                    now_s,
                    first_seq,
                    last_seq.max(closed_seq),
                );
                let sent_status = self.overlay.broadcast_status(status).await;
                self.inc_tx("mtSTATUS_CHANGE", sent_status as u64);

                if closed_ok && self.engine.phase() == ConsensusPhase::Accepted {
                    let pseudo_txs = self.build_flag_pseudo_txs_for(&closed);
                    let next_actions = self.engine.start_round_with_pseudo_txs(
                        now_s,
                        now_ms,
                        closed_hash,
                        closed.clone(),
                        &[],
                        self.proposing,
                        pseudo_txs,
                    );
                    queue.extend(next_actions);
                    self.apply_lcl_transition(&closed, false).await;
                }
            }
            Err(e) => {
                warn!(error = %e, "close_ledger failed");
                if self.engine.phase() == ConsensusPhase::Processing {
                    let (_, lcl_hash) = self.ledger_mgr.lcl();
                    if let Some(lcl_header) = self.ledger_mgr.get_header(&lcl_hash) {
                        let pseudo_txs = self.build_flag_pseudo_txs_for(&lcl_header);
                        let next_actions = self.engine.start_round_with_pseudo_txs(
                            now_s,
                            now_ms,
                            lcl_hash,
                            lcl_header.clone(),
                            &[],
                            self.proposing,
                            pseudo_txs,
                        );
                        queue.extend(next_actions);
                        self.apply_lcl_transition(&lcl_header, false).await;
                    }
                }
            }
        }
    }

    async fn apply_lcl_transition(&mut self, header: &LedgerHeader, backfill: bool) {
        let hash = header.hash256();
        let seq = header.ledger_seq;
        match self.ledger_mgr.switch_lcl(hash, seq) {
            SwitchLclResult::Switched | SwitchLclResult::AlreadyCurrent => {}
            SwitchLclResult::MissingState => {
                let now_ms = self.now_mono_ms();
                self.sync
                    .start_acquire_ledger(hash, Some(seq), now_ms, &self.ledger_mgr, &self.overlay)
                    .await;
                return;
            }
            SwitchLclResult::ConflictsWithValidated => {
                warn!(
                    %hash,
                    seq,
                    "ignoring LCL transition conflicting with already-validated ledger"
                );
                return;
            }
        }
        self.overlay
            .update_local_ledger(Some(hash), Some(Hash256(header.parent_hash)), Some(seq))
            .await;
        self.publish_validated_tip();
        if backfill {
            let now_ms = self.now_mono_ms();
            self.sync
                .backfill_missing_ancestors(header, now_ms, &self.ledger_mgr, &self.overlay)
                .await;
        }
        let promoted = self.sync_open_view_to_engine();
        self.broadcast_promoted_txs(promoted).await;
    }

    async fn broadcast_promoted_txs(&mut self, promoted: Vec<PromotedTx>) {
        if promoted.is_empty() {
            return;
        }
        let now_s = self.now_s();
        for item in promoted {
            let outcome = self
                .overlay
                .relay_transaction_outcome(
                    None,
                    TMTransaction {
                        raw_transaction: item.raw_tx,
                        status: TransactionStatus::TsCurrent,
                        receive_timestamp: Some(u64::from(now_s)),
                        deferred: Some(false),
                    },
                )
                .await;
            self.inc_tx("mtTRANSACTION", outcome.sent as u64);
            if item.is_deferred_rebroadcast
                && (outcome.sent > 0 || outcome.announced > 0 || outcome.all_peers_already_have)
            {
                self.rebroadcasted_txs.insert(item.tx_id);
                if let Some(entry) = self.deferred_txs.get_mut(&item.tx_id) {
                    entry.rebroadcasted = true;
                }
            }
        }
    }

    fn sync_open_view_to_engine(&mut self) -> Vec<PromotedTx> {
        let mut promoted = Vec::new();
        let prev = self.engine.prev_ledger().clone();
        let prev_hash = prev.hash256();
        if !self
            .ledger_mgr
            .switch_lcl(prev_hash, prev.ledger_seq)
            .is_ok()
        {
            return promoted;
        }
        self.open_round_local_rpc_admitted_bytes = 0;
        match self.last_open_view_seq {
            None => self.last_open_view_seq = Some(prev.ledger_seq),
            Some(last_seq) if prev.ledger_seq > last_seq => {
                self.lcl_advance_epoch = self.lcl_advance_epoch.saturating_add(1);
                self.last_open_view_seq = Some(prev.ledger_seq);
            }
            Some(_) => {}
        }
        let current_epoch = self.lcl_advance_epoch;
        if let Ok(view) = self.ledger_mgr.new_open_view() {
            self.open_view = view;
            self.reset_open_view_epoch();
            self.open_started = Instant::now();
            // Latch the latest adaptive cutover only when entering a new Open round so
            // admission boundaries remain strictly monotonic within each round (and are
            // not altered during non-Open WrongLedger intermediate ledger switches).
            if matches!(self.engine.phase(), ConsensusPhase::Open) {
                self.effective_tx_cutover_ms = self.pending_tx_cutover_ms;
            }
        }
        if let Some(snap) = self.ledger_mgr.get_resident_snapshot(&prev_hash) {
            self.tx_queue.refresh_fee_levels_if_changed(&self.open_view);
            let (tx_count, fee_levels) = closed_ledger_fee_levels(&snap.tx_map, &self.open_view);
            let evicted = self
                .tx_queue
                .update_from_closed_ledger_with_evicted(tx_count, fee_levels);
            self.cleanup_evicted_tx_queue_ids(evicted);
            self.update_negative_unl(&snap);
        } else {
            self.update_negative_unl_for(&prev);
        }
        self.refresh_flag_pseudo_txs();

        let replay_started = Instant::now();
        let replay_budget_ms = if self.is_subsecond() {
            SUBSECOND_OPEN_VIEW_REPLAY_BUDGET_MS
        } else {
            OPEN_VIEW_REPLAY_BUDGET_MS
        };
        let replay_budget = Duration::from_millis(replay_budget_ms);
        let max_held = self.effective_max_open_txs();

        if !self.deferred_txs.is_empty() || !self.held_txs.is_empty() {
            let mut pending = self.take_deferred_txs();
            // Prune expired deferred entries up front (before deserialization, sorting, and the
            // replay-budget loop) based on distinct observed LCL advances so catch-up jumps
            // never drop fresh transactions and expired IDs are unblocked in seen_txs/overlay.
            pending.retain(|tx_id, entry| {
                let ttl = if entry.needs_initial_broadcast {
                    DEFERRED_TX_TTL_LEDGERS.saturating_mul(3)
                } else {
                    DEFERRED_TX_TTL_LEDGERS
                };
                let keep = current_epoch.saturating_sub(entry.admitted_epoch) < ttl;
                if !keep {
                    self.seen_txs.remove(tx_id);
                    self.rebroadcasted_txs.remove(tx_id);
                    self.overlay.unmark_tx_seen(tx_id.0);
                }
                keep
            });
            let mut remaining_pending = pending.len();
            let mut remaining_pending_bytes: usize = pending.values().map(|e| e.raw_tx.len()).sum();
            let held = self.take_held_txs();

            struct CandidateTx {
                // Replay carried-over deferred txs (`false, false`) before newly-paced
                // deferred txs (`false, true`) and held `ter`-retry txs (`true, false`) so
                // carried-over local-RPC bytes are charged against the round budget before
                // newly-paced txs are admitted, while preserving per-account sequence order.
                sort_key: (bool, bool, [u8; 20], SeqProxy, Hash256),
                tx_id: Hash256,
                raw_tx: Vec<u8>,
                acct: AccountId,
                seq_proxy: SeqProxy,
                tx_obj: xrpl_codec::STObject,
                held_ttl: Option<u8>,
                admitted_epoch: u32,
                rebroadcasted: bool,
                is_local_rpc: bool,
                needs_initial_broadcast: bool,
            }

            let build_deferred = |(tx_id, entry): (Hash256, DeferredTxEntry)| {
                let tx_obj = deserialize(&entry.raw_tx).ok()?;
                Some(CandidateTx {
                    sort_key: (
                        false,
                        entry.needs_initial_broadcast,
                        entry.acct.0,
                        entry.seq_proxy,
                        tx_id,
                    ),
                    tx_id,
                    raw_tx: entry.raw_tx,
                    acct: entry.acct,
                    seq_proxy: entry.seq_proxy,
                    tx_obj,
                    held_ttl: None,
                    admitted_epoch: entry.admitted_epoch,
                    rebroadcasted: entry.rebroadcasted,
                    is_local_rpc: entry.is_local_rpc,
                    needs_initial_broadcast: entry.needs_initial_broadcast,
                })
            };
            let build_held = |(tx_id, (raw_tx, ttl)): (Hash256, (Vec<u8>, u8))| {
                let tx_obj = deserialize(&raw_tx).ok()?;
                let (acct, seq_proxy) = tx_account_seq(&tx_obj);
                Some(CandidateTx {
                    sort_key: (true, false, acct.0, seq_proxy, tx_id),
                    tx_id,
                    raw_tx,
                    acct,
                    seq_proxy,
                    tx_obj,
                    held_ttl: Some(ttl),
                    admitted_epoch: current_epoch,
                    rebroadcasted: false,
                    is_local_rpc: false,
                    needs_initial_broadcast: false,
                })
            };

            let total_cands = pending.len() + held.len();
            let mut candidates: Vec<CandidateTx> = if total_cands >= 16 {
                use rayon::prelude::*;
                sig_verify_pool().install(|| {
                    let mut out: Vec<CandidateTx> =
                        pending.into_par_iter().filter_map(build_deferred).collect();
                    out.par_extend(held.into_par_iter().filter_map(build_held));
                    out
                })
            } else {
                let mut out = Vec::with_capacity(total_cands);
                out.extend(pending.into_iter().filter_map(build_deferred));
                out.extend(held.into_iter().filter_map(build_held));
                out
            };
            candidates.sort_by_key(|a| a.sort_key);

            let mut engine = TransactionEngine::new();
            if let Some(nid) = self.cfg.network_id {
                engine = engine.with_network_id(nid);
            }
            if self.deferred_rebroadcast_budget.0 != prev.ledger_seq {
                self.deferred_rebroadcast_budget = (prev.ledger_seq, 0);
            }
            let mut iter = candidates.into_iter();
            while let Some(cand) = iter.next() {
                if cand.held_ttl.is_none() {
                    remaining_pending = remaining_pending.saturating_sub(1);
                    remaining_pending_bytes =
                        remaining_pending_bytes.saturating_sub(cand.raw_tx.len());
                }
                if replay_started.elapsed() >= replay_budget {
                    // Time-budget exceeded: preserve remaining (already age-pruned) deferred
                    // candidates up to count & byte caps, and age unreached held TTLs so held
                    // floods expire rather than persisting indefinitely.
                    for rem in std::iter::once(cand).chain(iter) {
                        match rem.held_ttl {
                            None => {
                                let tx_id = rem.tx_id;
                                if !self.insert_deferred_tx_entry(
                                    tx_id,
                                    DeferredTxEntry {
                                        raw_tx: rem.raw_tx,
                                        acct: rem.acct,
                                        seq_proxy: rem.seq_proxy,
                                        admitted_epoch: rem.admitted_epoch,
                                        rebroadcasted: rem.rebroadcasted,
                                        is_local_rpc: rem.is_local_rpc,
                                        needs_initial_broadcast: rem.needs_initial_broadcast,
                                    },
                                ) {
                                    self.seen_txs.remove(&tx_id);
                                    self.overlay.unmark_tx_seen(tx_id.0);
                                }
                            }
                            Some(ttl) if ttl > 1 => {
                                if !self.insert_held_tx_for_account(
                                    rem.tx_id,
                                    rem.raw_tx,
                                    ttl - 1,
                                    Some(rem.acct),
                                ) {
                                    self.cleanup_evicted_tx_queue_ids([rem.tx_id]);
                                }
                            }
                            Some(_) => {
                                self.cleanup_evicted_tx_queue_ids([rem.tx_id]);
                            }
                        }
                    }
                    return promoted;
                }
                if cand.held_ttl.is_some()
                    && (self.deferred_txs.len().saturating_add(remaining_pending) >= max_held
                        || self
                            .deferred_txs_bytes
                            .saturating_add(remaining_pending_bytes)
                            .saturating_add(cand.raw_tx.len())
                            > self.effective_max_tx_pool_bytes()
                        || !self.can_insert_deferred_tx(&cand.tx_id, cand.raw_tx.len()))
                {
                    if let Some(ttl) = cand.held_ttl {
                        if ttl > 1 {
                            if !self.insert_held_tx_for_account(
                                cand.tx_id,
                                cand.raw_tx,
                                ttl - 1,
                                Some(cand.acct),
                            ) {
                                self.cleanup_evicted_tx_queue_ids([cand.tx_id]);
                            }
                        } else {
                            self.cleanup_evicted_tx_queue_ids([cand.tx_id]);
                        }
                    }
                    continue;
                }
                if cand.needs_initial_broadcast
                    && !self.try_consume_open_round_local_rpc_budget(true, cand.raw_tx.len())
                {
                    let tx_id = cand.tx_id;
                    if !self.insert_deferred_tx_entry(
                        tx_id,
                        DeferredTxEntry {
                            raw_tx: cand.raw_tx,
                            acct: cand.acct,
                            seq_proxy: cand.seq_proxy,
                            admitted_epoch: cand.admitted_epoch,
                            rebroadcasted: cand.rebroadcasted,
                            is_local_rpc: cand.is_local_rpc,
                            needs_initial_broadcast: true,
                        },
                    ) {
                        self.seen_txs.remove(&tx_id);
                        self.overlay.unmark_tx_seen(tx_id.0);
                    }
                    continue;
                }
                if self.tx_queue.escalated(&self.open_view, &cand.tx_obj) {
                    if cand.needs_initial_broadcast {
                        // Ensure subsequent tx_queue promotion broadcasts this tx to peers.
                        self.seen_txs.remove(&cand.tx_id);
                    }
                    let (ter, evicted) = self.tx_queue.enqueue_with_evicted(
                        &self.open_view,
                        cand.tx_id,
                        &cand.tx_obj,
                        cand.raw_tx,
                    );
                    self.cleanup_evicted_tx_queue_ids(evicted);
                    if matches!(
                        ter,
                        TER::TelCanNotQueue | TER::TelCanNotQueueFull | TER::TelCanNotQueueFee
                    ) {
                        self.cleanup_evicted_tx_queue_ids([cand.tx_id]);
                    }
                    continue;
                }
                let replay_flags = if !is_pseudo_tx(&cand.tx_obj)
                    && self
                        .ledger_mgr
                        .is_sig_verified(&cand.tx_id, self.open_view.rules())
                {
                    ApplyFlags::PREVERIFIED_SIG
                } else {
                    ApplyFlags::NONE
                };
                if let Ok(res) = engine.apply(&mut self.open_view, &cand.tx_obj, replay_flags) {
                    if (res.applied || res.ter.is_ter_retry())
                        && replay_flags == ApplyFlags::NONE
                        && !is_pseudo_tx(&cand.tx_obj)
                    {
                        self.ledger_mgr
                            .record_verified_sig(cand.tx_id, self.open_view.rules());
                    }
                    if res.applied {
                        if cand.is_local_rpc {
                            self.reset_open_view_epoch();
                        } else {
                            self.bump_open_view_epoch();
                        }
                        let newly_seen = self.seen_txs.insert(cand.tx_id);
                        let _ = self.engine.submit_open_tx(cand.raw_tx.clone());
                        if cand.is_local_rpc && !cand.needs_initial_broadcast && self.is_subsecond()
                        {
                            // Charge carried-over local-RPC txs against this round's byte
                            // budget so newly-paced txs cannot double-stuff a round after a
                            // prior round closed before including them (P2P-relayed txs are
                            // never charged so peer traffic cannot starve local RPC).
                            self.open_round_local_rpc_admitted_bytes = self
                                .open_round_local_rpc_admitted_bytes
                                .saturating_add(cand.raw_tx.len());
                        }
                        let rebroadcasted =
                            cand.rebroadcasted || self.rebroadcasted_txs.contains(&cand.tx_id);
                        let age = current_epoch.saturating_sub(cand.admitted_epoch);
                        if cand.needs_initial_broadcast
                            || (cand.held_ttl.is_some() && newly_seen && !rebroadcasted)
                        {
                            promoted.push(PromotedTx {
                                tx_id: cand.tx_id,
                                raw_tx: cand.raw_tx.clone(),
                                is_deferred_rebroadcast: false,
                            });
                        } else if cand.held_ttl.is_none()
                            && !rebroadcasted
                            && age >= DEFERRED_TX_REBROADCAST_AGE
                            && self.deferred_rebroadcast_budget.1
                                < MAX_DEFERRED_REBROADCAST_PER_LEDGER
                        {
                            promoted.push(PromotedTx {
                                tx_id: cand.tx_id,
                                raw_tx: cand.raw_tx.clone(),
                                is_deferred_rebroadcast: true,
                            });
                            self.deferred_rebroadcast_budget.1 += 1;
                        }
                        let tx_id = cand.tx_id;
                        let promoted_epoch = if cand.needs_initial_broadcast {
                            current_epoch
                        } else {
                            cand.admitted_epoch
                        };
                        if !self.insert_deferred_tx_entry(
                            tx_id,
                            DeferredTxEntry {
                                raw_tx: cand.raw_tx,
                                acct: cand.acct,
                                seq_proxy: cand.seq_proxy,
                                admitted_epoch: promoted_epoch,
                                rebroadcasted,
                                is_local_rpc: cand.is_local_rpc,
                                needs_initial_broadcast: false,
                            },
                        ) {
                            self.seen_txs.remove(&tx_id);
                            self.overlay.unmark_tx_seen(tx_id.0);
                        }
                    } else if res.ter.is_ter_retry() {
                        if cand.needs_initial_broadcast {
                            // Preserve initial broadcast eligibility when later promoted from held_txs.
                            self.seen_txs.remove(&cand.tx_id);
                        }
                        match cand.held_ttl {
                            None => {
                                if !self.insert_held_tx_for_account(
                                    cand.tx_id,
                                    cand.raw_tx,
                                    6,
                                    Some(cand.acct),
                                ) {
                                    self.cleanup_evicted_tx_queue_ids([cand.tx_id]);
                                }
                            }
                            Some(ttl) if ttl > 1 => {
                                if !self.insert_held_tx_for_account(
                                    cand.tx_id,
                                    cand.raw_tx,
                                    ttl - 1,
                                    Some(cand.acct),
                                ) {
                                    self.cleanup_evicted_tx_queue_ids([cand.tx_id]);
                                }
                            }
                            Some(_) => {
                                self.cleanup_evicted_tx_queue_ids([cand.tx_id]);
                            }
                        }
                    }
                }
            }
        }
        if replay_started.elapsed() < replay_budget && !self.tx_queue.is_empty() {
            self.tx_queue.refresh_fee_levels_if_changed(&self.open_view);
            let mut engine = TransactionEngine::new();
            if let Some(nid) = self.cfg.network_id {
                engine = engine.with_network_id(nid);
            }
            let mut to_retry: Vec<(Hash256, crate::tx_queue::QueuedTx)> = Vec::new();
            let mut blocked_accounts: HashSet<AccountId> = HashSet::new();
            let mut blocked_unattempted: Vec<(Hash256, crate::tx_queue::QueuedTx)> = Vec::new();
            while replay_started.elapsed() < replay_budget {
                let Some((id, mut item)) = self.tx_queue.pop_next_eligible() else {
                    break;
                };
                let Some(tx) =
                    crate::tx_queue::TxQueue::decode_eligible(&self.open_view, &mut item)
                else {
                    self.cleanup_evicted_tx_queue_ids([id]);
                    continue;
                };
                if !item.is_ticket()
                    && !blocked_accounts.is_empty()
                    && blocked_accounts.contains(&item.account())
                {
                    blocked_unattempted.push((id, item));
                    continue;
                }
                if !self.can_insert_deferred_tx(&id, item.raw.len()) {
                    self.tx_queue.requeue_unattempted(id, item);
                    break;
                }
                if self.tx_queue.escalated(&self.open_view, &tx) {
                    if !item.is_ticket() {
                        blocked_accounts.insert(item.account());
                    }
                    to_retry.push((id, item));
                    continue;
                }
                let replay_flags = if !is_pseudo_tx(&tx)
                    && self.ledger_mgr.is_sig_verified(&id, self.open_view.rules())
                {
                    ApplyFlags::PREVERIFIED_SIG
                } else {
                    ApplyFlags::NONE
                };
                match engine.apply(&mut self.open_view, &tx, replay_flags) {
                    Ok(res) if res.applied => {
                        self.bump_open_view_epoch();
                        if replay_flags == ApplyFlags::NONE && !is_pseudo_tx(&tx) {
                            self.ledger_mgr
                                .record_verified_sig(id, self.open_view.rules());
                        }
                        self.remove_held_tx(&id);
                        let newly_seen = self.seen_txs.insert(id);
                        let _ = self.engine.submit_open_tx(item.raw.clone());
                        if newly_seen && !self.rebroadcasted_txs.contains(&id) {
                            promoted.push(PromotedTx {
                                tx_id: id,
                                raw_tx: item.raw.clone(),
                                is_deferred_rebroadcast: false,
                            });
                        }
                        let (acct, seq_proxy) = tx_account_seq(&tx);
                        self.insert_deferred_tx(id, item.raw, acct, seq_proxy);
                    }
                    Ok(res) if res.ter.is_ter_retry() => {
                        if replay_flags == ApplyFlags::NONE && !is_pseudo_tx(&tx) {
                            self.ledger_mgr
                                .record_verified_sig(id, self.open_view.rules());
                        }
                        if !item.is_ticket() {
                            blocked_accounts.insert(item.account());
                        }
                        to_retry.push((id, item));
                    }
                    _ => {
                        self.cleanup_evicted_tx_queue_ids([id]);
                    }
                }
            }
            for (id, item) in blocked_unattempted {
                self.tx_queue.requeue_unattempted(id, item);
            }
            for (id, item) in to_retry {
                let ttl_exhausted = item.ttl <= 1;
                self.tx_queue.retry(id, item);
                if ttl_exhausted {
                    self.cleanup_evicted_tx_queue_ids([id]);
                }
            }
        }
        promoted
    }

    fn cleanup_evicted_tx_queue_ids(&mut self, evicted: impl IntoIterator<Item = Hash256>) {
        for ev_id in evicted {
            if !self.deferred_txs.contains_key(&ev_id) && !self.held_txs.contains_key(&ev_id) {
                self.seen_txs.remove(&ev_id);
                self.rebroadcasted_txs.remove(&ev_id);
                self.overlay.unmark_tx_seen(ev_id.0);
            }
        }
    }

    fn inc_rx(&mut self, msg_type: &str, count: u64) {
        if count == 0 {
            return;
        }
        let entry = self
            .overlay_rx_counts
            .entry(msg_type.to_owned())
            .or_insert(0);
        *entry = entry.saturating_add(count);
    }

    pub(crate) fn inc_tx(&mut self, msg_type: &str, count: u64) {
        if count == 0 {
            return;
        }
        let entry = self
            .overlay_tx_counts
            .entry(msg_type.to_owned())
            .or_insert(0);
        *entry = entry.saturating_add(count);
    }

    fn sync_round_phase_timer(&mut self) {
        match self.engine.phase() {
            ConsensusPhase::Establish => {
                if self.establish_started.is_none() {
                    self.establish_started = Some(Instant::now());
                }
            }
            ConsensusPhase::Open => {
                self.establish_started = None;
            }
            ConsensusPhase::Processing | ConsensusPhase::Accepted => {}
        }
    }

    fn is_actively_proposing(&self) -> bool {
        self.proposing && self.engine.mode() == ConsensusMode::Proposing
    }

    pub(crate) fn server_state_str(&self, peer_count: usize, val_seq: u32) -> &'static str {
        if self.bootstrap.is_some() {
            "syncing"
        } else if self.engine.mode() == ConsensusMode::WrongLedger {
            "connected"
        } else if self.is_actively_proposing() {
            if val_seq > 1 || self.cfg.standalone || peer_count > 0 {
                "validating"
            } else {
                "proposing"
            }
        } else {
            "full"
        }
    }

    fn record_validation_arrival(&mut self, val: &SignedValidation, is_self: bool) {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let master_pk = self
            .engine
            .resolve_validator_master(&val.signer_pub_key)
            .copied();
        let display_pk = master_pk.unwrap_or(val.signer_pub_key).to_base58();
        let signer_b58 = val.signer_pub_key.to_base58();
        let matches_challenger_builtin = CHALLENGER_TRACKED_KEYS.contains(&display_pk.as_str())
            || CHALLENGER_TRACKED_KEYS.contains(&signer_b58.as_str());
        let matches_custom_track =
            std::env::var("CHALLENGER_RACE_TRACK_KEY")
                .ok()
                .is_some_and(|k| {
                    let t = k.trim();
                    !t.is_empty() && (t == display_pk || t == signer_b58)
                });
        let is_tracked_observer =
            !self.proposing && (matches_challenger_builtin || matches_custom_track);
        let is_self = is_self
            || is_tracked_observer
            || self.cfg.validator_keys.as_ref().is_some_and(|vk| {
                vk.public_key == val.signer_pub_key || master_pk.is_some_and(|m| m == vk.public_key)
            });
        let resolved_node_id = master_pk.map_or(val.node_id, |m| m.node_id());
        let is_unl = self
            .engine
            .validation_tracker()
            .is_trusted(&resolved_node_id);
        // Gate telemetry admission to the live ledger window (and trusted/tracked validators when
        // a UNL is configured) so stale or untrusted spam cannot evict live UNL race data.
        let (lcl_seq, _) = self.ledger_mgr.lcl();
        let in_window = val.ledger_seq >= lcl_seq.saturating_sub(4)
            && val.ledger_seq <= lcl_seq.saturating_add(4);
        let has_unl = self.engine.validation_tracker().unl_size() > 0;
        if !in_window || (!is_self && has_unl && !is_unl) {
            return;
        }
        let label_pk = if matches_challenger_builtin {
            CHALLENGER_TRACKED_KEYS[0].to_owned()
        } else {
            display_pk
        };
        self.validation_race.record_arrival(
            val.ledger_seq,
            val.ledger_hash.to_string(),
            label_pk,
            now_ms,
            is_self,
            is_unl,
        );
    }

    pub(crate) async fn build_telemetry(&mut self) -> TelemetrySnapshot {
        let now_s = self.now_s();
        let peer_infos = self.overlay.peers().await;
        let peer_count = peer_infos.len();
        let tls_peer_count = peer_infos.iter().filter(|p| p.tls).count();

        let (lcl_seq, lcl_hash) = self.ledger_mgr.lcl();
        let (val_seq, val_hash) = self.ledger_mgr.validated();
        let lcl_snap = self.ledger_mgr.get_resident_snapshot(&lcl_hash);
        let val_snap = self.ledger_mgr.get_resident_snapshot(&val_hash);
        let lcl_header = lcl_snap
            .as_ref()
            .map(|s| s.header.clone())
            .or_else(|| self.ledger_mgr.get_header(&lcl_hash));
        let val_header = val_snap
            .as_ref()
            .map(|s| s.header.clone())
            .or_else(|| self.ledger_mgr.get_header(&val_hash));

        let flat_leaves = self.ledger_mgr.flat_live_leaf_count();
        let lcl_summary = header_to_summary(
            lcl_seq,
            lcl_hash,
            lcl_header.as_ref(),
            lcl_snap.as_ref(),
            flat_leaves,
        );
        let val_summary = header_to_summary(
            val_seq,
            val_hash,
            val_header.as_ref(),
            val_snap.as_ref(),
            flat_leaves,
        );

        let last_burned_drops = lcl_header
            .as_ref()
            .map_or(0, |h| self.ledger_mgr.last_burned_drops(h));
        let total_drops = lcl_summary.total_drops;
        let total_burned_drops = K_MAX_NATIVE_N.saturating_sub(total_drops);
        let drops_conserved =
            lcl_summary.total_drops <= K_MAX_NATIVE_N && val_summary.total_drops <= K_MAX_NATIVE_N;

        let fees = self.ledger_mgr.fees();
        let history = self.ledger_mgr.recent_ledger_history(20);
        let nodestore = self.ledger_mgr.nodestore_stats();

        let pubkey_validator = self
            .cfg
            .validator_keys
            .as_ref()
            .map(|vk| vk.public_key.to_base58())
            .or_else(|| {
                if self.cfg.standalone {
                    Some(self.cfg.node_public_key.to_base58())
                } else {
                    None
                }
            });

        let node = NodeTelemetry {
            build_version: format!("challenger-{}", env!("CARGO_PKG_VERSION")),
            server_state: self.server_state_str(peer_count, val_seq).to_owned(),
            pubkey_node: self.cfg.node_public_key.to_base58(),
            pubkey_validator,
            node_id: hex::encode_upper(self.cfg.node_public_key.node_id()),
            standalone: self.cfg.standalone,
            proposing: self.proposing,
            network_id: self.cfg.network_id,
            uptime_s: self.boot_instant.elapsed().as_secs(),
            ripple_time_s: now_s,
            rpc_addr: self.cfg.rpc_addr.map(|a| a.to_string()),
            peer_addr: self.overlay.local_addr().to_string(),
            transport_mode: self.overlay.transport_mode().to_string(),
            complete_ledgers: self.ledger_mgr.complete_ledgers(),
            quorum: self.engine.validation_tracker().quorum(),
        };

        let cinfo = self.engine.consensus_info();
        let parms = self.engine.parms().clone();
        let round_duration_ms = match self.engine.phase() {
            ConsensusPhase::Establish => self.establish_started.map_or_else(
                || self.engine.round_elapsed_ms(),
                |t| u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX),
            ),
            ConsensusPhase::Open => {
                u64::try_from(self.open_started.elapsed().as_millis()).unwrap_or(u64::MAX)
            }
            ConsensusPhase::Processing | ConsensusPhase::Accepted => self.engine.round_elapsed_ms(),
        };

        let stages = [
            AvalancheState::Init,
            AvalancheState::Mid,
            AvalancheState::Late,
            AvalancheState::Stuck,
        ]
        .into_iter()
        .map(|s| {
            let c = parms.cutoff(s);
            AvalancheStageThreshold {
                stage: format!("{s:?}"),
                time_pct: c.consensus_time_pct,
                required_pct: c.consensus_pct,
            }
        })
        .collect();

        let avalanche_thresholds = AvalancheThresholds {
            stages,
            init_pct: parms.av_init_pct,
            mid_pct: parms.av_mid_pct,
            late_pct: parms.av_late_pct,
            stuck_pct: parms.av_stuck_pct,
            min_consensus_pct: parms.min_consensus_pct,
            av_ct_consensus_pct: parms.av_ct_consensus_pct,
            av_min_rounds: parms.av_min_rounds,
            av_stalled_rounds: parms.av_stalled_rounds,
        };

        let proposals: Vec<ProposalEntry> = self
            .engine
            .peer_proposals()
            .values()
            .map(|pp| ProposalEntry {
                node_id: hex::encode_upper(pp.proposal.node_id),
                public_key: pp.public_key.to_base58(),
                prev_ledger: pp.proposal.prev_ledger.to_string(),
                position: pp.proposal.position.to_string(),
                propose_seq: pp.proposal.propose_seq,
                close_time: pp.proposal.close_time,
                time_seen: pp.proposal.time_seen,
                is_bow_out: pp.proposal.is_bow_out(),
            })
            .collect();

        let disputes: Vec<DisputeEntry> = self
            .engine
            .disputes()
            .into_iter()
            .map(|d| DisputeEntry {
                tx_id: d.id().to_string(),
                our_vote: d.our_vote(),
                yays: d.yays(),
                nays: d.nays(),
                avalanche_state: format!("{:?}", d.avalanche_state()),
                current_vote_counter: d.current_vote_counter(),
            })
            .collect();

        let tracker = self.engine.validation_tracker();
        let trusted_ids = tracker.trusted_node_ids();
        let (laggards_count, offline_count) =
            tracker.laggards(cinfo.ledger_seq, &trusted_ids, now_s);
        let lcl_validations_count = tracker.trusted_full_count(&lcl_hash);
        let current_vals = tracker.current_validations();

        let unl_pk_by_id: BTreeMap<[u8; 20], NodePublicKey> = tracker
            .trusted_keys()
            .map(|pk| (pk.node_id(), *pk))
            .collect();
        let trusted_validators: Vec<TrustedValidatorEntry> = trusted_ids
            .iter()
            .map(|id| {
                let latest = current_vals.get(id);
                let online = latest.is_some_and(|v| {
                    v.seen_time.saturating_add(parms.validation_freshness_s) > now_s
                });
                let pubkey = unl_pk_by_id
                    .get(id)
                    .map(NodePublicKey::to_base58)
                    .or_else(|| latest.map(|v| v.signer_pub_key.to_base58()))
                    .unwrap_or_else(|| hex::encode_upper(id));
                TrustedValidatorEntry {
                    node_id: hex::encode_upper(id),
                    public_key: pubkey,
                    latest_seq: latest.map(|v| v.ledger_seq),
                    latest_hash: latest.map(|v| v.ledger_hash.to_string()),
                    is_full: latest.map(|v| v.is_full),
                    seen_time: latest.map(|v| v.seen_time),
                    online,
                }
            })
            .collect();

        let mut validations_received: Vec<ValidationEntry> = current_vals
            .values()
            .map(|v| ValidationEntry {
                node_id: hex::encode_upper(v.node_id),
                signer_pub_key: v.signer_pub_key.to_base58(),
                ledger_seq: v.ledger_seq,
                ledger_hash: v.ledger_hash.to_string(),
                consensus_hash: v.consensus_hash.map(|h| h.to_string()),
                signing_time: v.signing_time,
                seen_time: v.seen_time,
                is_full: v.is_full,
                trusted: v.trusted,
                cookie: v.cookie,
            })
            .collect();
        validations_received.sort_by(|a, b| {
            b.ledger_seq
                .cmp(&a.ledger_seq)
                .then_with(|| a.node_id.cmp(&b.node_id))
        });

        let acquiring_ledgers: Vec<AcquiringLedgerEntry> = tracker
            .acquiring_ledgers()
            .into_iter()
            .map(|(ledger_seq, ledger_hash, pcount)| AcquiringLedgerEntry {
                ledger_seq,
                ledger_hash: ledger_hash.to_string(),
                peer_count: pcount,
            })
            .collect();

        let consensus = ConsensusTelemetry {
            phase: cinfo.phase.to_string(),
            mode: cinfo.mode.to_string(),
            consensus_state: cinfo.consensus_state.map(|s| format!("{s:?}")),
            proposing: cinfo.proposing,
            synched: cinfo.synched,
            ledger_seq: cinfo.ledger_seq,
            prev_ledger_hash: cinfo.prev_ledger_hash.to_string(),
            propose_seq: cinfo.propose_seq,
            round_duration_ms,
            round_elapsed_ms: self.engine.round_elapsed_ms(),
            prev_round_ms: cinfo.prev_round_ms,
            converge_percent: cinfo.converge_percent,
            close_resolution_s: cinfo.close_resolution,
            have_time_consensus: cinfo.have_time_consensus,
            clock_offset_s: self.engine.last_clock_offset_s(),
            close_time_avalanche_state: format!("{:?}", self.engine.close_time_avalanche_state()),
            avalanche_thresholds,
            peer_proposals_count: cinfo.peer_proposals,
            prev_proposers: cinfo.prev_proposers,
            proposals,
            disputed_txs_count: cinfo.disputed_txs,
            disputes,
            unl_size: tracker.unl_size(),
            unl_quorum: tracker.quorum(),
            lcl_validations_count,
            validations_received_count: validations_received.len(),
            laggards_count,
            offline_count,
            trusted_validators,
            validations_received,
            acquiring_ledgers,
            validation_race: self.validation_race.snapshot(),
        };

        let ledger = LedgerTelemetry {
            lcl: lcl_summary,
            validated: val_summary,
            initial_drops: K_MAX_NATIVE_N,
            total_drops,
            total_burned_drops,
            last_burned_drops,
            drops_conserved,
            open: OpenLedgerTelemetry {
                seq: lcl_seq.saturating_add(1),
                candidate_tx_count: self.open_view.tx_count() as usize,
                engine_open_tx_count: self.engine.open_tx_count(),
                deferred_tx_count: self.deferred_txs.len(),
                held_tx_count: self.held_txs.len(),
                seen_tx_count: self.seen_txs.len(),
                fees: FeeTelemetry {
                    base_drops: fees.base_drops,
                    reserve_base_drops: fees.reserve_base_drops,
                    reserve_increment_drops: fees.reserve_increment_drops,
                },
            },
            history,
        };

        let peers: Vec<PeerTelemetry> = peer_infos
            .into_iter()
            .map(|p| PeerTelemetry {
                id: p.id.to_string(),
                addr: p.addr.to_string(),
                direction: match p.direction {
                    PeerDirection::Inbound => "inbound".to_owned(),
                    PeerDirection::Outbound => "outbound".to_owned(),
                },
                tls: p.tls,
                tls_version: p.tls_version,
                session_cookie_binding: if p.tls {
                    "tls_finished_verified".to_owned()
                } else {
                    "plain_tcp".to_owned()
                },
                state: match p.state {
                    PeerState::Connecting => "Connecting".to_owned(),
                    PeerState::Handshaking => "Handshaking".to_owned(),
                    PeerState::Active => "Active".to_owned(),
                    PeerState::Disconnected => "Disconnected".to_owned(),
                },
                protocol_version: p.protocol_version.to_string(),
                public_key: p.public_key.to_base58(),
                node_id: hex::encode_upper(p.public_key.node_id()),
                closed_ledger: p.closed_ledger.map(|h| h.to_string()),
                previous_ledger: p.previous_ledger.map(|h| h.to_string()),
                ledger_seq: p.ledger_seq,
                node_status: p.node_status.map(|s| format!("{s:?}")),
                tracking: match p.tracking {
                    TrackingState::Unknown => "Unknown".to_owned(),
                    TrackingState::Converged => "Converged".to_owned(),
                    TrackingState::Diverged => "Diverged".to_owned(),
                },
                latency_ms: p
                    .latency
                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            })
            .collect();

        let rx = self.overlay_rx_counts.clone();
        let mut tx = self.overlay_tx_counts.clone();
        let pings_sent = self.overlay.pings_sent();
        if pings_sent > 0 {
            let entry = tx.entry("mtPING".to_owned()).or_insert(0);
            *entry = entry.saturating_add(pings_sent);
        }
        let sync_gets = self.sync.sent_get_ledger_count();
        if sync_gets > 0 {
            let entry = tx.entry("mtGET_LEDGER".to_owned()).or_insert(0);
            *entry = entry.saturating_add(sync_gets);
        }
        let rx_total: u64 = rx.values().copied().sum();
        let tx_total: u64 = tx.values().copied().sum();
        let sync_telemetry = self.sync.telemetry();

        let overlay = OverlayTelemetry {
            transport_mode: self.overlay.transport_mode().to_string(),
            peer_count,
            tls_peer_count,
            peers,
            message_counters: OverlayMessageCounters {
                rx,
                tx,
                rx_total,
                tx_total,
            },
            gossip_efficiency: GossipEfficiencyTelemetry::from_overlay_stats(
                self.overlay.gossip_stats(),
            ),
            sync: sync_telemetry,
        };

        let all_states = self.ledger_mgr.amendment_table().all_states();
        let mut mainnet_96_enabled = 0usize;
        let mut enabled_count = 0usize;
        let mut supported_count = 0usize;
        let mut vetoed_count = 0usize;
        let mut obsolete_count = 0usize;
        let mut majority_count = 0usize;

        let mut items: Vec<AmendmentItem> = all_states
            .into_iter()
            .map(|e| {
                let in_mainnet_96 = AmendmentRegistry::is_mainnet_amendment(&e.id);
                if in_mainnet_96 && e.enabled {
                    mainnet_96_enabled += 1;
                }
                if e.enabled {
                    enabled_count += 1;
                }
                if e.supported {
                    supported_count += 1;
                }
                if e.vetoed {
                    vetoed_count += 1;
                }
                if e.obsolete {
                    obsolete_count += 1;
                }
                if e.majority.is_some() {
                    majority_count += 1;
                }
                AmendmentItem {
                    id: e.id.to_string(),
                    name: e.name.clone(),
                    in_mainnet_96,
                    enabled: e.enabled,
                    supported: e.supported,
                    vetoed: e.vetoed,
                    obsolete: e.obsolete,
                    majority: e.majority,
                    count: e.count,
                    threshold: e.threshold,
                    validations: e.validations,
                }
            })
            .collect();
        items.sort_by(|a, b| {
            b.in_mainnet_96
                .cmp(&a.in_mainnet_96)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.id.cmp(&b.id))
        });

        let amendments = AmendmentsTelemetry {
            flag_ledger: FlagLedgerCountdown::from_lcl_seq(lcl_seq),
            summary: AmendmentsSummary {
                total: items.len(),
                mainnet_96_total: 96,
                mainnet_96_enabled,
                enabled: enabled_count,
                supported: supported_count,
                vetoed: vetoed_count,
                obsolete: obsolete_count,
                majority: majority_count,
            },
            items,
        };

        let (rss_bytes, vsz_bytes) = read_process_memory_bytes();
        let validated_seq = self.ledger_mgr.validated().0;
        let durable_seq = self.ledger_mgr.durable_validated().0;
        let peer_tip_seq = self.sync.consensus_peer_seq();
        let m = &self.rpc_metrics;
        let runtime = RuntimeTelemetry {
            rss_bytes,
            vsz_bytes,
            event_loop_max_stall_ms: self.event_loop_max_stall_ms,
            event_loop_stalls: self.event_loop_stalls.clone(),
            last_ledger_acquire_ms: self.sync.last_ledger_acquire_ms(),
            last_store_persist_ms: self.ledger_mgr.last_store_persist_ms(),
            last_close_ledger_ms: self.last_close_ledger_ms,
            wrong_ledger_switches_total: self.wrong_ledger_switches_total,
            validated_tip_lag_ledgers: peer_tip_seq.saturating_sub(validated_seq),
            complete_ledgers_gaps: self.ledger_mgr.complete_ledgers_gaps(),
            validated_durable_lag_ledgers: validated_seq.saturating_sub(durable_seq),
            http_connections_accepted_total: m
                .http_connections_accepted_total
                .load(Ordering::Relaxed),
            http_connections_active: m.http_connections_active.load(Ordering::Relaxed),
            http_connections_rejected_total: m
                .http_connections_rejected_total
                .load(Ordering::Relaxed),
            http_keepalive_requests_total: m.http_keepalive_requests_total.load(Ordering::Relaxed),
            rpc_requests_total: m.rpc_requests_total.load(Ordering::Relaxed),
            rpc_requests_rejected_overload_total: m
                .rpc_requests_rejected_overload_total
                .load(Ordering::Relaxed),
            rpc_inflight_reads: m.rpc_inflight_reads.load(Ordering::Relaxed),
            rpc_inflight_writes: m.rpc_inflight_writes.load(Ordering::Relaxed),
            rpc_queue_wait_us_max: m.rpc_queue_wait_us_max.load(Ordering::Relaxed),
            overlay_bulk_dropped_total: m.overlay_bulk_dropped_total.load(Ordering::Relaxed),
        };

        TelemetrySnapshot {
            schema_version: 1,
            node,
            consensus,
            ledger,
            overlay,
            amendments,
            nodestore,
            runtime,
        }
    }
}

fn seeded_overlay_counters() -> BTreeMap<String, u64> {
    let mut map = BTreeMap::new();
    for name in CORE_OVERLAY_MESSAGE_TYPES {
        map.insert(name.to_owned(), 0);
    }
    map
}

fn header_to_summary(
    seq: u32,
    hash: Hash256,
    header: Option<&LedgerHeader>,
    snap: Option<&LedgerSnapshot>,
    flat_leaves: usize,
) -> LedgerSummary {
    match header {
        Some(h) => LedgerSummary {
            ledger_seq: h.ledger_seq,
            ledger_hash: hex::encode_upper(h.hash),
            parent_hash: hex::encode_upper(h.parent_hash),
            account_hash: hex::encode_upper(h.account_hash),
            tx_hash: hex::encode_upper(h.tx_hash),
            total_drops: h.drops,
            close_time: h.close_time,
            close_time_resolution: h.close_time_resolution,
            close_flags: h.close_flags,
            close_agreed: h.close_agree(),
            accepted: h.accepted,
            validated: h.validated,
            // Avoid O(N) full-tree `SHAMap::len()` walks over 20M-entry Mainnet state
            // maps inside the 500ms telemetry tick; use Bonneville's O(1) live leaf count.
            state_leaf_count: flat_leaves,
            tx_leaf_count: snap.map_or(0, |s| s.tx_map.len()),
        },
        None => LedgerSummary {
            ledger_seq: seq,
            ledger_hash: hash.to_string(),
            parent_hash: Hash256::ZERO.to_string(),
            account_hash: Hash256::ZERO.to_string(),
            tx_hash: Hash256::ZERO.to_string(),
            total_drops: 0,
            close_time: 0,
            close_time_resolution: 10,
            close_flags: 0,
            close_agreed: false,
            accepted: false,
            validated: false,
            state_leaf_count: 0,
            tx_leaf_count: 0,
        },
    }
}

fn discovered_addr(raw: &str, hops: u32, peer: SocketAddr) -> Option<SocketAddr> {
    use std::net::IpAddr;
    let addr: SocketAddr = raw.parse().ok()?;
    if addr.port() == 0 || hops > 6 {
        return None;
    }
    let ip = if hops == 0 { peer.ip() } else { addr.ip() }.to_canonical();
    // Never let a peer supply a private destination. An explicitly connected
    // loopback peer may announce its own port for local clusters.
    let public = match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            (1..224).contains(&a)
                && !v.is_loopback()
                && !v.is_private()
                && !v.is_link_local()
                && !v.is_documentation()
                && !(a == 100 && (64..128).contains(&b))
                && !(a == 192 && b == 0 && c == 0)
                && !(a == 198 && (18..=19).contains(&b))
        }
        IpAddr::V6(v) => {
            let [a, b, ..] = v.segments();
            a & 0xe000 == 0x2000 && !(a == 0x2001 && b == 0xdb8) && a != 0x2002
        }
    };
    (public || (hops == 0 && ip.is_loopback())).then_some(SocketAddr::new(ip, addr.port()))
}

async fn run_peer_connector(
    overlay: OverlayHandle,
    targets: Vec<SocketAddr>,
    local_addr: SocketAddr,
    max_outbound: usize,
    allow_discovery: bool,
    mut discovered: mpsc::Receiver<SocketAddr>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut first = true;
    let learned_cap = (max_outbound * 4).max(128);
    let mut learned = BTreeMap::<SocketAddr, (Instant, Instant)>::new();
    let mut target_keys: BTreeMap<SocketAddr, NodePublicKey> = BTreeMap::new();
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let peers = overlay.peers().await;
        let connected_addrs: HashSet<SocketAddr> = peers.iter().map(|p| p.addr).collect();
        let connected_keys: HashSet<NodePublicKey> = peers.iter().map(|p| p.public_key).collect();
        let now = Instant::now();
        learned.retain(|addr, (last_seen, _)| {
            let keep = now.duration_since(*last_seen) < Duration::from_secs(300);
            if !keep {
                target_keys.remove(addr);
            }
            keep
        });
        if allow_discovery {
            for _ in 0..64 {
                let Ok(addr) = discovered.try_recv() else {
                    break;
                };
                if addr != local_addr && !targets.contains(&addr) {
                    if let Some((last_seen, _)) = learned.get_mut(&addr) {
                        *last_seen = now;
                    } else if learned.len() < learned_cap {
                        learned.insert(addr, (now, now));
                    }
                }
            }
        }
        let mut candidates = Vec::new();
        if allow_discovery
            && peers
                .iter()
                .filter(|p| p.direction == PeerDirection::Outbound)
                .count()
                < max_outbound
        {
            for (&addr, (_, retry)) in learned
                .iter_mut()
                .filter(|(addr, (_, retry))| *retry <= now && !connected_addrs.contains(addr))
                .take(24)
            {
                *retry = now + Duration::from_secs(30);
                candidates.push(addr);
            }
        }
        let mut dial_set = tokio::task::JoinSet::new();
        for &addr in targets.iter().chain(&candidates) {
            if *shutdown_rx.borrow() {
                break;
            }
            if addr == local_addr
                || connected_addrs.contains(&addr)
                || target_keys
                    .get(&addr)
                    .is_some_and(|pk| connected_keys.contains(pk))
            {
                continue;
            }
            let ov = overlay.clone();
            dial_set.spawn(async move { (addr, ov.connect(addr).await) });
        }
        while let Some(joined) = dial_set.join_next().await {
            let Ok((addr, res)) = joined else {
                continue;
            };
            match res {
                Ok(pid) => {
                    if let Some(info) = overlay.peers().await.into_iter().find(|p| p.id == pid) {
                        target_keys.insert(addr, info.public_key);
                    }
                }
                Err(e) => {
                    let msg = e.to_string();
                    if let Some((_, key_str)) = msg.split_once("duplicate peer connection: ") {
                        if let Ok(pk) = NodePublicKey::from_base58(key_str.trim()) {
                            target_keys.insert(addr, pk);
                        }
                    }
                }
            }
        }
        let delay = if first {
            first = false;
            Duration::from_millis(350)
        } else {
            Duration::from_millis(PEER_RECONNECT_INTERVAL_MS)
        };
        // Keep `sleep(delay)` above `discovered.recv()` so a flood of remote `TMEndpoints`
        // cannot bypass reconnect backoff and trigger continuous dialing (`VAR-B1`).
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            () = tokio::time::sleep(delay) => {}
            Some(addr) = discovered.recv() => {
                let now = Instant::now();
                if addr != local_addr && !targets.contains(&addr) {
                    if let Some((last_seen, _)) = learned.get_mut(&addr) {
                        *last_seen = now;
                    } else if learned.len() < 64 {
                        learned.insert(addr, (now, now));
                    }
                }
            }
        }
    }
}

fn build_status_change(
    proposing: bool,
    event: NodeEvent,
    header: &LedgerHeader,
    now_s: u32,
    first_seq: u32,
    last_seq: u32,
) -> TMStatusChange {
    TMStatusChange {
        new_status: Some(if proposing {
            NodeStatus::NsValidating
        } else {
            NodeStatus::NsMonitoring
        }),
        new_event: Some(event),
        ledger_seq: Some(header.ledger_seq),
        ledger_hash: Some(Hash256(header.hash)),
        ledger_hash_previous: Some(Hash256(header.parent_hash)),
        network_time: Some(u64::from(now_s)),
        first_seq: Some(first_seq),
        last_seq: Some(last_seq),
    }
}

fn ripple_epoch_now_u32() -> u32 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().saturating_sub(RIPPLE_EPOCH_UNIX_OFFSET))
        .unwrap_or(0);
    u32::try_from(secs).unwrap_or(u32::MAX)
}

pub(crate) fn tx_account_seq(tx_obj: &xrpl_codec::STObject) -> (AccountId, SeqProxy) {
    let account = tx_obj
        .get_account(&sf::ACCOUNT)
        .unwrap_or(AccountId([0u8; 20]));
    let seq = tx_obj.get_u32(&sf::SEQUENCE).unwrap_or(0);
    let seq_proxy = if seq == 0 {
        if let Some(ticket) = tx_obj.get_u32(&sf::TICKET_SEQUENCE) {
            SeqProxy::ticket(ticket)
        } else {
            SeqProxy::seq(0)
        }
    } else {
        SeqProxy::seq(seq)
    };
    (account, seq_proxy)
}

fn closed_ledger_fee_levels(tx_map: &xrpl_shamap::SHAMap, view: &OpenView) -> (usize, Vec<u128>) {
    let mut count = 0usize;
    let mut levels = Vec::new();
    let is_with_meta = tx_map.kind() == SHAMapKind::TransactionWithMeta;
    for (_, payload) in tx_map.iter() {
        count += 1;
        let tx_bytes = if is_with_meta {
            let mut slice = payload;
            let Ok(txb) = xrpl_codec::read_vl(&mut slice) else {
                continue;
            };
            txb
        } else {
            payload
        };
        if let Ok(tx_obj) = xrpl_codec::deserialize_with_options(tx_bytes, false) {
            if !is_pseudo_tx(&tx_obj) {
                if let Some(lvl) = TxQueue::fee_level(view, &tx_obj) {
                    levels.push(lvl);
                }
            }
        }
    }
    (count, levels)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handle::NodeCommand;
    use serde_json::{json, Value};
    use xrpl_codec::{
        serialize, sign_transaction, transaction_id, STAmount, STObject, TransactionType,
    };
    use xrpl_consensus::{ConsensusParms, LedgerExecutor};
    use xrpl_crypto::{KeyType, Seed};

    fn make_signed_payment(
        seed_phrase: &str,
        dst: AccountId,
        drops: u64,
        seq: u32,
    ) -> (Hash256, Vec<u8>) {
        let (pk, sk) = Seed::from_passphrase(seed_phrase)
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, pk.account_id()).unwrap();
        tx.set_account(sf::DESTINATION, dst).unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(drops).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        let mut signed = tx;
        sign_transaction(&mut signed, pk.as_public_key(), sk.as_secret_key()).unwrap();
        let raw = serialize(&signed).unwrap();
        let id = transaction_id(&signed).unwrap();
        (id, raw)
    }

    async fn build_test_runtime(standalone: bool) -> NodeRuntime {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/node_unit_tmp")
            .join(format!(
                "{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.standalone = standalone;
        cfg.start_fresh = true;
        cfg.rpc_addr = None;
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.resolved_node_db_path = dir;
        let mut ledger_mgr = LedgerManager::open_or_init(&cfg).unwrap();
        let lcl_snap = ledger_mgr.lcl_snapshot().unwrap();
        let mut overlay_cfg = OverlayConfig::new(
            cfg.node_public_key,
            cfg.node_private_key.clone(),
            cfg.peer_addr,
        );
        #[cfg(test)]
        {
            overlay_cfg.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
        }
        let (overlay, overlay_rx) = OverlayManager::start(overlay_cfg).await.unwrap();
        let consensus_cfg = ConsensusConfig {
            validator_keys: Some((cfg.node_public_key, cfg.node_private_key.clone())),
            parms: ConsensusParms::default(),
            trusted_unl: vec![cfg.node_public_key],
            proposing: true,
            require_trusted_proposals: true,
            validation_cookie: 1,
            quorum_override: Some(1),
        };
        let engine = ConsensusEngine::new(
            consensus_cfg,
            lcl_snap.header.clone(),
            ripple_epoch_now_u32(),
            0,
        );
        let open_view = ledger_mgr.new_open_view().unwrap();
        let (_cmd_tx, cmd_rx) = mpsc::channel(16);
        let (_admin_cmd_tx, admin_cmd_rx) = mpsc::channel(16);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (telemetry_tx, _telemetry_rx) = watch::channel(None);
        let init_parms = cfg.effective_consensus_parms();
        let is_subsecond = is_subsecond_parms(&init_parms);
        let ws_streams = WsBroadcastChannels::new_for_mode(is_subsecond);
        let (validated_tip_tx, _validated_tip_rx) =
            watch::channel(build_published_tip(&ledger_mgr));
        let rpc_metrics = Arc::new(RpcRuntimeMetrics::default());
        let (compact_tx, compact_rx) = mpsc::channel(1);
        let (_close_tx, close_rx) = mpsc::channel(4);
        let decider = DeciderPlugin::new(cfg.node_db.path.as_deref());
        let seen_txs_cap = if is_subsecond {
            SUBSECOND_MAX_SEEN_CACHE
        } else {
            MAX_SEEN_CACHE
        };
        let compaction_check_interval =
            next_compaction_check_interval(cfg.resolved_node_db_path.to_string_lossy().as_bytes());
        let init_open_floor = init_parms
            .ledger_idle_interval_ms
            .min(init_parms.ledger_min_close_ms);
        let effective_tx_cutover_ms = compute_adaptive_tx_cutover_ms(
            init_parms.tx_cutover_before_close_ms,
            init_open_floor,
            &[],
        );
        NodeRuntime {
            tx_queue: TxQueue::with_config_and_mode(
                standalone,
                &cfg.transaction_queue,
                is_subsecond,
            ),
            static_unl: cfg.validators.clone(),
            discovery_tx: mpsc::channel(1).0,
            bootstrap: None,
            validator_list: ValidatorList::default(),
            last_vl_collection: None,
            cfg,
            proposing: true,
            boot_instant: Instant::now(),
            ledger_mgr,
            engine,
            open_view,
            open_view_epoch: 0,
            open_view_snapshot_cache: None,
            sync: SyncEngine::new(),
            store_tx: None,
            store_rx: mpsc::channel(1).1,
            validated_tip_slot: Arc::new((
                std::sync::Mutex::new((None, false)),
                std::sync::Condvar::new(),
            )),
            store_thread: None,
            pending_store_queue: VecDeque::new(),
            pending_store_hashes: HashMap::new(),
            compact_tx,
            compact_rx,
            close_tx: None,
            close_rx,
            close_in_flight: false,
            last_compaction_check: Instant::now(),
            compaction_check_interval,
            compaction_in_flight: false,
            effective_tx_cutover_ms,
            pending_tx_cutover_ms: effective_tx_cutover_ms,
            last_cutover_refresh: Instant::now(),
            open_round_local_rpc_admitted_bytes: 0,
            paced_deferred_txs_bytes: 0,
            overlay,
            overlay_rx,
            consensus_overlay_queue: BoundedEventQueue::new(
                MAX_CONSENSUS_OVERLAY_QUEUE,
                MAX_CONSENSUS_OVERLAY_QUEUE_BYTES,
            ),
            ledger_data_overlay_queue: BoundedEventQueue::new(
                MAX_LEDGER_DATA_OVERLAY_QUEUE,
                MAX_LEDGER_DATA_OVERLAY_QUEUE_BYTES,
            ),
            bulk_overlay_queue: BoundedEventQueue::new(
                MAX_BULK_OVERLAY_QUEUE,
                MAX_BULK_OVERLAY_QUEUE_BYTES,
            ),
            verified_tx_requeue: VecDeque::new(),
            verified_tx_requeue_bytes: 0,
            pending_submit_batches: VecDeque::new(),
            get_ledger_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_GET_LEDGER_READS)),
            cmd_rx,
            admin_cmd_rx,
            shutdown_rx,
            telemetry_tx,
            ws_streams,
            ws_tx_work_tx: None,
            ws_proposed_tx_work_tx: None,
            ws_tx_pending_gap: Arc::new(AtomicU64::new(0)),
            ws_tx_gen: AtomicU64::new(0),
            last_ws_streamed_validated_seq: 0,
            last_broadcast_phase_str: "open",
            last_broadcast_server_state: "",
            validated_tip_tx,
            tip_snapshot_retry_needed: AtomicBool::new(false),
            rpc_metrics,
            recent_tx_cache: Arc::new(crate::rpc::history::RecentTxCache::default()),
            last_telemetry_publish: Instant::now()
                .checked_sub(Duration::from_secs(10))
                .unwrap_or_else(Instant::now),
            last_endpoints_gossip: Instant::now(),
            open_started: Instant::now(),
            establish_started: None,
            deferred_txs: BTreeMap::new(),
            deferred_txs_bytes: 0,
            deferred_slots: HashMap::new(),
            held_txs: BTreeMap::new(),
            held_txs_bytes: 0,
            held_tx_accounts: HashMap::new(),
            held_per_account: HashMap::new(),
            peer_bad_tx_strikes: HashMap::new(),
            tel_can_not_queue_dedup: HashMap::new(),
            seen_txs: RotatingSet::new(seen_txs_cap),
            rebroadcasted_txs: RotatingSet::new(seen_txs_cap),
            deferred_rebroadcast_budget: (0, 0),
            last_open_view_seq: None,
            lcl_advance_epoch: 0,
            seen_proposals: RotatingSet::new(MAX_SEEN_CACHE),
            relayed_proposals: RotatingSet::new(MAX_SEEN_CACHE),
            seen_validations: RotatingSet::new(MAX_SEEN_CACHE),
            last_self_validation: None,
            validation_race: ValidationRaceTracker::default(),
            overlay_rx_counts: seeded_overlay_counters(),
            overlay_tx_counts: seeded_overlay_counters(),
            event_loop_max_stall_ms: 0,
            compaction_window_max_stall_ms: 0,
            compaction_consecutive_deferrals: 0,
            event_loop_stalls: BTreeMap::new(),
            last_close_ledger_ms: 0,
            wrong_ledger_switches_total: 0,
            decider,
        }
    }

    #[tokio::test]
    async fn sync_open_view_orders_by_account_sequence_and_submit_holds_pre_seq_in_establish() {
        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let dst = Seed::from_passphrase("dst-node-unit")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        let (id1, raw1) = make_signed_payment("masterpassphrase", dst, 20_000_000, 1);
        let (id2, raw2) = make_signed_payment("masterpassphrase", dst, 15_000_000, 2);
        let (id3, raw3) = make_signed_payment("masterpassphrase", dst, 12_000_000, 3);

        // Even if raw3 is in held_txs and raw1/raw2 are inserted regardless of hash order,
        // sync_open_view_to_engine applies seq 1 -> seq 2 -> seq 3 deterministically.
        let (acct1, seq1) = tx_account_seq(&deserialize(&raw1).unwrap());
        let (acct2, seq2) = tx_account_seq(&deserialize(&raw2).unwrap());
        rt.insert_deferred_tx(id2, raw2, acct2, seq2);
        rt.insert_deferred_tx(id1, raw1, acct1, seq1);
        rt.insert_held_tx(id3, raw3.clone(), 6);
        let promoted = rt.sync_open_view_to_engine();
        assert_eq!(
            promoted,
            vec![PromotedTx {
                tx_id: id3,
                raw_tx: raw3,
                is_deferred_rebroadcast: false,
            }]
        );

        assert!(rt.deferred_txs.contains_key(&id1));
        assert!(rt.deferred_txs.contains_key(&id2));
        assert!(rt.deferred_txs.contains_key(&id3));
        assert!(rt.held_txs.is_empty());

        // Move engine to Establish (non-Open phase) and submit seq=5 (TerPreSeq) via RPC
        let now_s = rt.now_s();
        let _ = rt.engine.timer_entry(now_s + 25, 25_000);
        assert_eq!(rt.engine.phase(), ConsensusPhase::Establish);

        let (id5, raw5) = make_signed_payment("masterpassphrase", dst, 11_000_000, 5);
        let res_pre = rt
            .handle_submit_rpc(&json!({ "tx_blob": hex::encode_upper(&raw5) }))
            .await
            .unwrap();
        assert_eq!(res_pre["engine_result"], "terPRE_SEQ");
        assert_eq!(res_pre["kept"], Value::Bool(true));
        assert_eq!(res_pre["accepted"], Value::Bool(true));
        assert_eq!(res_pre["applied"], Value::Bool(false));
        assert!(rt.held_txs.contains_key(&id5));

        // fail_hard=true must NOT hold terPRE_SEQ
        let (id6, raw6) = make_signed_payment("masterpassphrase", dst, 11_000_000, 6);
        let res_hard = rt
            .handle_submit_rpc(&json!({ "tx_blob": hex::encode_upper(&raw6), "fail_hard": true }))
            .await
            .unwrap();
        assert_eq!(res_hard["engine_result"], "terPRE_SEQ");
        assert_eq!(res_hard["kept"], Value::Bool(false));
        assert_eq!(res_hard["accepted"], Value::Bool(false));
        assert!(!rt.held_txs.contains_key(&id6));

        // Verify consensus_info includes previous_proposers
        let cinfo = rt.build_consensus_info();
        assert!(cinfo["info"].get("previous_proposers").is_some());

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn close_ledger_action_retains_retried_txs_in_held_txs() {
        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let dst = Seed::from_passphrase("dst-retried")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        let (id1, raw1) = make_signed_payment("masterpassphrase", dst, 20_000_000, 1);
        let (id_future, raw_future) = make_signed_payment("masterpassphrase", dst, 10_000_000, 50);

        let (acct1, seq1) = tx_account_seq(&deserialize(&raw1).unwrap());
        let (acct_f, seq_f) = tx_account_seq(&deserialize(&raw_future).unwrap());
        rt.insert_deferred_tx(id1, raw1.clone(), acct1, seq1);
        rt.insert_deferred_tx(id_future, raw_future.clone(), acct_f, seq_f);
        rt.engine.submit_open_tx(raw1).unwrap();
        rt.engine.submit_open_tx(raw_future).unwrap();

        let now_s = rt.now_s();
        let actions = rt.engine.simulate(now_s, 1_000, Some(100));
        rt.process_actions(actions).await;

        // Applied tx1 removed from both; retried tx_future moved to held_txs (ttl decremented by sync_open_view_to_engine)
        assert!(!rt.deferred_txs.contains_key(&id1));
        assert!(!rt.deferred_txs.contains_key(&id_future));
        assert!(rt.held_txs.contains_key(&id_future));

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn deferred_tx_rebroadcasts_once_and_expires_after_ttl() {
        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let dst = Seed::from_passphrase("dst-deferred-ttl")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        let (id1, raw1) = make_signed_payment("masterpassphrase", dst, 20_000_000, 1);
        let (acct1, seq1) = tx_account_seq(&deserialize(&raw1).unwrap());
        rt.insert_deferred_tx(id1, raw1.clone(), acct1, seq1);

        // Repeated syncs at the same ledger sequence must NOT advance age or rebroadcast.
        for _ in 0..3 {
            assert!(rt.sync_open_view_to_engine().is_empty());
            assert!(rt.deferred_txs.contains_key(&id1));
            assert!(!rt.deferred_txs[&id1].rebroadcasted);
            assert_eq!(rt.open_view.tx_count(), 1);
        }

        let mut now_s = rt.now_s();
        for close_idx in 1..=DEFERRED_TX_TTL_LEDGERS {
            let prev = rt.engine.prev_ledger().clone();
            let close_time = prev.close_time.saturating_add(10);
            let req = CloseLedgerRequest {
                parent_header: prev.clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            let outcome = rt.ledger_mgr.close_ledger_with_outcome(&req).unwrap();
            let closed = outcome.header;
            rt.engine.start_round(
                now_s,
                u64::from(close_idx) * 1_000,
                closed.hash256(),
                closed,
                &[],
                true,
            );
            now_s += 10;

            let promoted = rt.sync_open_view_to_engine();
            if close_idx == DEFERRED_TX_REBROADCAST_AGE {
                assert_eq!(
                    promoted,
                    vec![PromotedTx {
                        tx_id: id1,
                        raw_tx: raw1.clone(),
                        is_deferred_rebroadcast: true,
                    }]
                );
                // Rebroadcast is not committed until broadcast_promoted_txs delivers to a peer;
                // simulate successful delivery commit here to verify single-shot suppression.
                assert!(!rt.deferred_txs[&id1].rebroadcasted);
                rt.rebroadcasted_txs.insert(id1);
                rt.deferred_txs.get_mut(&id1).unwrap().rebroadcasted = true;
                assert_eq!(rt.open_view.tx_count(), 1);
            } else if close_idx < DEFERRED_TX_TTL_LEDGERS {
                assert!(promoted.is_empty());
                assert!(rt.deferred_txs.contains_key(&id1));
                assert_eq!(rt.open_view.tx_count(), 1);
            } else {
                // Close DEFERRED_TX_TTL_LEDGERS: age == 8 -> pruned before mutating open_view.
                assert!(promoted.is_empty());
                assert!(!rt.deferred_txs.contains_key(&id1));
                assert!(!rt.has_deferred_slot(acct1, seq1));
                assert_eq!(rt.open_view.tx_count(), 0);
            }
        }

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn sync_open_view_returns_newly_promoted_held_txs_and_keeps_still_retried() {
        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let dst = Seed::from_passphrase("dst-promoted-unit")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        let (id1, raw1) = make_signed_payment("masterpassphrase", dst, 20_000_000, 1);
        let (id2, raw2) = make_signed_payment("masterpassphrase", dst, 15_000_000, 2);
        let (id_future, raw_future) = make_signed_payment("masterpassphrase", dst, 10_000_000, 50);

        let (acct1, seq1) = tx_account_seq(&deserialize(&raw1).unwrap());
        rt.insert_deferred_tx(id1, raw1, acct1, seq1);
        rt.insert_held_tx(id2, raw2.clone(), 6);
        rt.insert_held_tx(id_future, raw_future.clone(), 6);

        let promoted = rt.sync_open_view_to_engine();
        assert_eq!(
            promoted,
            vec![PromotedTx {
                tx_id: id2,
                raw_tx: raw2,
                is_deferred_rebroadcast: false,
            }]
        );
        assert!(rt.deferred_txs.contains_key(&id1));
        assert!(rt.deferred_txs.contains_key(&id2));
        assert!(rt.seen_txs.contains(&id2));
        assert_eq!(rt.held_txs.get(&id_future), Some(&(raw_future, 5)));

        // fail_hard=true on tecNO_DST_INSUF_XRP returns applied=false, kept=false, accepted=false
        let unfunded_dst = Seed::from_passphrase("dst-unfunded-fail-hard")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();
        let (_id_tec, raw_tec) = make_signed_payment("masterpassphrase", unfunded_dst, 1_000, 3);
        let res_tec = rt
            .handle_submit_rpc(
                &json!({ "tx_blob": hex::encode_upper(&raw_tec), "fail_hard": true }),
            )
            .await
            .unwrap();
        assert_eq!(res_tec["engine_result"], "tecNO_DST_INSUF_XRP");
        assert_eq!(res_tec["applied"], Value::Bool(false));
        assert_eq!(res_tec["kept"], Value::Bool(false));
        assert_eq!(res_tec["broadcast"], Value::Bool(false));
        assert_eq!(res_tec["accepted"], Value::Bool(false));

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn due_consensus_tick_runs_before_queued_rpc() {
        let mut rt = build_test_runtime(true).await;
        let dir = rt.cfg.resolved_node_db_path.clone();
        let (cmd_tx, cmd_rx) = mpsc::channel(1);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        rt.cmd_rx = cmd_rx;
        rt.shutdown_rx = shutdown_rx;
        rt.open_started -= Duration::from_millis(STANDALONE_IDLE_CLOSE_MS);
        let (reply, result) = tokio::sync::oneshot::channel();
        cmd_tx
            .send(QueuedCommand {
                enqueued_at: Instant::now(),
                cmd: NodeCommand::ServerInfo(reply),
            })
            .await
            .unwrap();
        let node = tokio::spawn(rt.run());
        let info = tokio::time::timeout(Duration::from_secs(2), result)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        shutdown_tx.send(true).unwrap();
        node.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(info["info"]["validated_ledger"]["seq"], 2);
    }

    #[tokio::test]
    async fn negative_unl_changes_quorum_and_filters_votes_after_flag_close_and_restart() {
        use xrpl_codec::{STObject, TransactionType};
        use xrpl_consensus::{canonical_tx_order, CloseLedgerRequest, ValidationPayload};

        let mut rt = build_test_runtime(false).await;
        let dir = rt.cfg.resolved_node_db_path.clone();
        let mut cfg = rt.cfg.clone();
        let keys: Vec<_> = (0..6)
            .map(|i| {
                Seed::from_passphrase(&format!("nunl-runtime-{i}"))
                    .derive_node_keypair(xrpl_crypto::KeyType::Secp256k1)
                    .unwrap()
            })
            .collect();
        cfg.validators = keys.iter().map(|(pk, _)| *pk).collect();
        let mut hdr = rt.ledger_mgr.lcl_snapshot().unwrap().header;
        for seq in 2..=511 {
            let mut set = TxSet::new();
            if seq == 256 {
                let mut tx = STObject::new();
                tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::UNLModify.as_u16())
                    .unwrap();
                tx.set_account(sf::ACCOUNT, AccountId([0; 20])).unwrap();
                tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(0).unwrap())
                    .unwrap();
                tx.set_u32(sf::SEQUENCE, 0).unwrap();
                tx.set_vl(sf::SIGNING_PUB_KEY, Vec::new()).unwrap();
                tx.set_u8(sf::UNL_MODIFY_DISABLING, 1).unwrap();
                tx.set_u32(sf::LEDGER_SEQUENCE, seq).unwrap();
                tx.set_vl(
                    sf::UNL_MODIFY_VALIDATOR,
                    cfg.validators[0].as_bytes().to_vec(),
                )
                .unwrap();
                set.insert_raw(xrpl_codec::serialize(&tx).unwrap()).unwrap();
            }
            hdr = rt
                .ledger_mgr
                .close_ledger(&CloseLedgerRequest {
                    parent_header: hdr,
                    ordered_txs: canonical_tx_order(&set).unwrap(),
                    tx_set: set,
                    close_time: 100 + seq * 10,
                    close_time_agreed: true,
                    close_time_resolution: 10,
                    consensus_fail: false,
                })
                .unwrap();
        }
        let now = rt.now_s();
        let consensus_cfg = ConsensusConfig {
            validator_keys: Some((cfg.node_public_key, cfg.node_private_key.clone())),
            parms: ConsensusParms::default(),
            trusted_unl: cfg.validators.clone(),
            proposing: true,
            require_trusted_proposals: true,
            validation_cookie: 1,
            quorum_override: None,
        };
        rt.engine = ConsensusEngine::new(consensus_cfg, hdr.clone(), now, 0);
        let tracker = rt.engine.validation_tracker_mut();
        assert_eq!(
            tracker.quorum(),
            5,
            "pending disable must not change quorum"
        );
        for (pk, sk) in keys.iter().take(4) {
            let signed = SignedValidation::build_and_sign(
                &ValidationPayload {
                    ledger_seq: 511,
                    ledger_hash: hdr.hash256(),
                    signing_time: now,
                    is_full: true,
                    consensus_hash: None,
                    close_time: None,
                    cookie: None,
                    validated_hash: None,
                    load_fee: None,
                    server_version: None,
                    base_fee_drops: None,
                    reserve_base_drops: None,
                    reserve_increment_drops: None,
                    amendments: Some(vec![xrpl_tx_engine::feature_ids::FIX_DIRECTORY_LIMIT]),
                },
                pk,
                sk,
            )
            .unwrap();
            tracker.add(now, signed);
        }
        assert_eq!(tracker.voting_validations(&hdr.hash256(), 511).count(), 4);
        let actions = rt.engine.simulate(now, 0, None);
        rt.process_actions(actions).await;
        let tracker = rt.engine.validation_tracker();
        assert_eq!(tracker.quorum(), 4);
        assert_eq!(tracker.voting_validations(&hdr.hash256(), 511).count(), 3);
        let (seq, hash) = rt.ledger_mgr.lcl();
        assert_eq!(seq, 512);
        rt.ledger_mgr.mark_validated(hash, seq).unwrap();
        rt.ledger_mgr.sync_on_shutdown().unwrap();
        rt.overlay.shutdown().await;
        drop(rt);

        cfg.start_fresh = false;
        let running = ValidatorNode::start(cfg).await.unwrap();
        let info = running
            .handle()
            .call_rpc("server_info", json!({}))
            .await
            .unwrap();
        assert_eq!(info["info"]["validation_quorum"], 4);
        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn amendment_votes_require_parent_hash_and_quorum_for_flag_plus_one() {
        use xrpl_consensus::{CloseLedgerRequest, LedgerExecutor, ValidationPayload};
        use xrpl_tx_engine::{feature_ids, flags::TF_GOT_MAJORITY};

        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();
        let now_s = rt.now_s();
        let mut head = rt.ledger_mgr.lcl_snapshot().unwrap().header;
        for seq in 2..=255 {
            head = rt
                .ledger_mgr
                .close_ledger(&CloseLedgerRequest {
                    parent_header: head,
                    tx_set: TxSet::new(),
                    ordered_txs: Vec::new(),
                    close_time: 100 + seq * 10,
                    close_time_agreed: true,
                    close_time_resolution: 10,
                    consensus_fail: false,
                })
                .unwrap();
        }
        let voting = head;
        let flag = rt
            .ledger_mgr
            .close_ledger(&CloseLedgerRequest {
                parent_header: voting.clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: voting.close_time + 10,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .unwrap();
        let keys: Vec<_> = (0..5)
            .map(|i| {
                Seed::from_passphrase(&format!("amendment-flag-plus-one-{i}"))
                    .derive_node_keypair(xrpl_crypto::KeyType::Secp256k1)
                    .unwrap()
            })
            .collect();
        let amendment = feature_ids::FIX_DIRECTORY_LIMIT;
        rt.ledger_mgr
            .amendment_table_mut()
            .apply_upvote(amendment, None);
        rt.engine.validation_tracker_mut().trust_changed(
            &keys[..4].iter().map(|(pk, _)| *pk).collect::<Vec<_>>(),
            &[],
        );
        rt.engine
            .validation_tracker_mut()
            .set_quorum_override(Some(2));

        let sign = |i: usize, ledger_hash, ledger_seq, is_full| {
            let (pk, sk) = &keys[i];
            SignedValidation::build_and_sign(
                &ValidationPayload {
                    ledger_hash,
                    ledger_seq,
                    is_full,
                    signing_time: now_s,
                    consensus_hash: None,
                    close_time: None,
                    cookie: None,
                    validated_hash: None,
                    load_fee: None,
                    server_version: None,
                    base_fee_drops: None,
                    reserve_base_drops: None,
                    reserve_increment_drops: None,
                    amendments: Some(vec![amendment]),
                },
                pk,
                sk,
            )
            .unwrap()
        };
        for val in [
            sign(0, voting.hash256(), 255, true),
            sign(1, Hash256([5; 32]), 255, true),
            sign(2, voting.hash256(), 255, false),
            sign(4, voting.hash256(), 255, true),
        ] {
            rt.engine.peer_validation(now_s, val).unwrap();
        }
        assert!(
            rt.build_flag_pseudo_txs_for(&flag).is_empty(),
            "one eligible vote cannot meet quorum"
        );
        rt.engine
            .peer_validation(now_s, sign(3, voting.hash256(), 255, true))
            .unwrap();
        assert!(
            rt.build_flag_pseudo_txs_for(&voting).is_empty(),
            "flag ledger itself must not include EnableAmendment"
        );
        let txs = rt.build_flag_pseudo_txs_for(&flag);
        assert!(
            txs.iter().any(|raw| {
                let tx = deserialize(raw).unwrap();
                tx.get_h256(&sf::AMENDMENT) == Some(amendment)
                    && tx.get_u32(&sf::LEDGER_SEQUENCE) == Some(257)
                    && tx.get_u32(&sf::FLAGS) == Some(TF_GOT_MAJORITY)
            }),
            "the voting parent's quorum must propose EnableAmendment for ledger 257"
        );

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn account_info_uses_snapshot_rules_not_global_rules() {
        use xrpl_tx_engine::feature_ids;

        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        // Snapshot at genesis has NO amendments enabled in its Keylet::amendments() SLE
        let genesis_snap = rt.ledger_mgr.get_snapshot_by_seq(1).unwrap().unwrap();
        let genesis_rules = rt.ledger_mgr.rules_for_snapshot(&genesis_snap).unwrap();
        assert!(!genesis_rules.enabled(&feature_ids::FIX_DIRECTORY_LIMIT));

        // Mutate global amendment_table to enable FIX_DIRECTORY_LIMIT (simulating later epoch)
        rt.ledger_mgr
            .amendment_table_mut()
            .apply_config_amendments(&[(
                feature_ids::FIX_DIRECTORY_LIMIT,
                "fixDirectoryLimit".to_owned(),
            )]);
        assert!(rt
            .ledger_mgr
            .rules()
            .enabled(&feature_ids::FIX_DIRECTORY_LIMIT));
        // Snapshot's own rules remain unchanged (independent of global table)
        let snap_rules_after = rt.ledger_mgr.rules_for_snapshot(&genesis_snap).unwrap();
        assert!(!snap_rules_after.enabled(&feature_ids::FIX_DIRECTORY_LIMIT));

        // account_info RPC on historical ledger 1 still succeeds cleanly
        let genesis_addr = crate::ledger_store::genesis_account_id().to_base58();
        let res = rt
            .handle_account_info_rpc(&json!({ "account": genesis_addr, "ledger_index": 1 }))
            .unwrap();
        assert_eq!(res["status"], "success");
        assert_eq!(res["validated"], Value::Bool(true));

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn external_enable_amendment_rpc_submit_and_inbound_tm_tx_are_rejected() {
        use xrpl_tx_engine::flags::TF_GOT_MAJORITY;
        use xrpl_tx_engine::{build_enable_amendment_pseudo_tx, feature_ids};

        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let pseudo =
            build_enable_amendment_pseudo_tx(feature_ids::AMM, 256, TF_GOT_MAJORITY).unwrap();
        let raw = serialize(&pseudo).unwrap();
        let tx_id = transaction_id(&pseudo).unwrap();

        // 1. RPC submit against open ledger must reject pseudo-tx with temINVALID.
        let rpc_res = rt
            .handle_submit_rpc(&json!({ "tx_blob": hex::encode_upper(&raw) }))
            .await
            .unwrap();
        assert_eq!(rpc_res["engine_result"], "temINVALID");
        assert_eq!(rpc_res["accepted"], Value::Bool(false));
        assert_eq!(rpc_res["applied"], Value::Bool(false));
        assert_eq!(rpc_res["broadcast"], Value::Bool(false));
        assert_eq!(rpc_res["kept"], Value::Bool(false));

        // 2. Inbound peer TMTransaction carrying pseudo-tx must be ignored cleanly.
        rt.handle_inbound_transaction(
            Some(PeerId(1)),
            TMTransaction {
                raw_transaction: raw,
                status: TransactionStatus::TsCurrent,
                receive_timestamp: Some(100),
                deferred: Some(false),
            },
        )
        .await;
        assert!(!rt.deferred_txs.contains_key(&tx_id));
        assert!(!rt.held_txs.contains_key(&tx_id));
        assert!(!rt.seen_txs.contains(&tx_id));

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn share_disputed_tx_suppresses_already_seen_tx() {
        let mut rt = build_test_runtime(false).await;
        let _db_dir = rt.cfg.resolved_node_db_path.clone();

        // Connect one peer so any outbound mtTRANSACTION broadcast increments overlay_tx_counts.
        let (peer_pk, peer_sk) = Seed::from_passphrase("share-disputed-peer")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut peer_cfg = OverlayConfig::new(peer_pk, peer_sk, "127.0.0.1:0".parse().unwrap());
        peer_cfg.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
        let (peer, _peer_rx) = OverlayManager::start(peer_cfg).await.unwrap();
        let _ = peer.connect(rt.overlay.local_addr()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while rt.overlay.peer_count().await < 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("peer did not connect to runtime");

        let raw_tx = vec![0xDE, 0xAD, 0x01, 0x02, 0x03];
        let tx_id = Hash256([0x42; 32]);

        // First ShareDisputedTx for an unseen tx relays once and marks it seen.
        rt.process_actions(vec![ConsensusAction::ShareDisputedTx {
            tx_id,
            raw_tx: raw_tx.clone(),
        }])
        .await;
        assert!(rt.seen_txs.contains(&tx_id));
        assert_eq!(
            rt.overlay_tx_counts
                .get("mtTRANSACTION")
                .copied()
                .unwrap_or(0),
            1
        );

        // Second ShareDisputedTx for the same already-seen tx must be suppressed (0 additional sends).
        rt.process_actions(vec![ConsensusAction::ShareDisputedTx { tx_id, raw_tx }])
            .await;
        assert_eq!(
            rt.overlay_tx_counts
                .get("mtTRANSACTION")
                .copied()
                .unwrap_or(0),
            1,
            "already-seen tx must not be re-broadcast by ShareDisputedTx"
        );

        peer.shutdown().await;
        rt.overlay.shutdown().await;
    }

    #[tokio::test]
    async fn voting_ledger_records_self_validation_before_flag_round_playback() {
        use xrpl_consensus::{
            CloseLedgerRequest, ConsensusAction, ConsensusConfig, ConsensusEngine, ConsensusParms,
            ConsensusPhase, LedgerExecutor, PeerProposal, Proposal, TxSet, ValidationPayload,
        };
        use xrpl_crypto::KeyType;
        use xrpl_tx_engine::feature_ids;

        let target_amendment = feature_ids::FIX_DIRECTORY_LIMIT;
        let keys: Vec<_> = (0..6)
            .map(|i| {
                Seed::from_passphrase(&format!("probe4-val-{i}"))
                    .derive_node_keypair(KeyType::Secp256k1)
                    .unwrap()
            })
            .collect();
        let unl: Vec<NodePublicKey> = keys.iter().map(|(pk, _)| *pk).collect();

        // Build NodeRuntime for V4 (index 4, which upvotes fixDirectoryLimit).
        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();
        rt.cfg.node_public_key = keys[4].0;
        rt.cfg.node_private_key = keys[4].1.clone();
        rt.cfg.validators = unl.clone();
        rt.cfg.quorum_override = Some(5);
        rt.ledger_mgr
            .amendment_table_mut()
            .apply_upvote(target_amendment, Some("fixDirectoryLimit"));

        // Separate peer LedgerManager for V0..V3/V5 to advance cleanly through 255.
        let mut peer_mgr =
            LedgerManager::new_in_memory_genesis(&[], xrpl_tx_engine::FeeSettings::default(), None)
                .unwrap();
        peer_mgr
            .amendment_table_mut()
            .apply_upvote(target_amendment, Some("fixDirectoryLimit"));

        let now_s = ripple_epoch_now_u32();
        let base_ct = (now_s.saturating_sub(2_600) / 10) * 10;
        let ct_255 = ((now_s + 20 + 5) / 10) * 10;

        let mut hdr_v4 = rt.ledger_mgr.lcl_snapshot().unwrap().header;
        let mut hdr_peer = peer_mgr.lcl_snapshot().unwrap().header;
        for seq in 2..=254u32 {
            let ct = base_ct + seq * 10;
            hdr_v4 = rt
                .ledger_mgr
                .close_ledger(&CloseLedgerRequest {
                    parent_header: hdr_v4,
                    tx_set: TxSet::new(),
                    ordered_txs: Vec::new(),
                    close_time: ct,
                    close_time_agreed: true,
                    close_time_resolution: 10,
                    consensus_fail: false,
                })
                .unwrap();
            hdr_peer = peer_mgr
                .close_ledger(&CloseLedgerRequest {
                    parent_header: hdr_peer,
                    tx_set: TxSet::new(),
                    ordered_txs: Vec::new(),
                    close_time: ct,
                    close_time_agreed: true,
                    close_time_resolution: 10,
                    consensus_fail: false,
                })
                .unwrap();
        }
        assert_eq!(hdr_v4.hash, hdr_peer.hash);

        let hdr_255_peer = peer_mgr
            .close_ledger(&CloseLedgerRequest {
                parent_header: hdr_peer,
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: ct_255,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .unwrap();
        let hdr_255_hash = hdr_255_peer.hash256();

        // Put V4's ConsensusEngine into ConsensusPhase::Processing of ledger 255.
        let consensus_cfg = ConsensusConfig {
            validator_keys: Some((keys[4].0, keys[4].1.clone())),
            parms: ConsensusParms::default(),
            trusted_unl: unl.clone(),
            proposing: true,
            require_trusted_proposals: true,
            validation_cookie: 1,
            quorum_override: Some(5),
        };
        rt.engine = ConsensusEngine::new(consensus_cfg, hdr_v4.clone(), now_s, 0);
        let _ = rt
            .engine
            .start_round(now_s, 0, hdr_v4.hash256(), hdr_v4.clone(), &[], true);
        let _ = rt.engine.timer_entry(now_s + 20, 20_000);
        assert_eq!(rt.engine.phase(), ConsensusPhase::Establish);

        for (pk, sk) in &keys {
            if *pk == keys[4].0 {
                continue;
            }
            let prop = Proposal {
                node_id: pk.node_id(),
                prev_ledger: hdr_v4.hash256(),
                position: Hash256::ZERO,
                propose_seq: 0,
                close_time: ct_255,
                time_seen: now_s + 20,
            };
            let signed_pp = PeerProposal::sign_new(prop, pk, sk).unwrap();
            let _ = rt.engine.peer_proposal(now_s + 20, signed_pp).unwrap();
        }
        let mut close_255_action = None;
        for step in 1..=10u32 {
            let acts = rt
                .engine
                .timer_entry(now_s + 20 + step, 20_000 + u64::from(step) * 1_000);
            if let Some(a) = acts
                .into_iter()
                .find(|a| matches!(a, ConsensusAction::CloseLedger(_)))
            {
                close_255_action = Some(a);
                break;
            }
        }
        assert_eq!(rt.engine.phase(), ConsensusPhase::Processing);
        let close_255_action =
            close_255_action.expect("V4 must emit CloseLedger(255) before entering Processing");

        // Attach a peer observer to capture V4's live TMProposeSet(256) broadcast.
        let (obs_pk, obs_sk) = Seed::from_passphrase("probe4-observer")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut obs_cfg = OverlayConfig::new(obs_pk, obs_sk, "127.0.0.1:0".parse().unwrap());
        obs_cfg.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
        let (obs_overlay, mut obs_rx) = OverlayManager::start(obs_cfg).await.unwrap();
        obs_overlay.connect(rt.overlay.local_addr()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(ev) = obs_rx.recv().await {
                if matches!(ev, OverlayEvent::PeerConnected(_)) {
                    break;
                }
            }
        })
        .await
        .unwrap();

        // Playback of peer proposals should start establishment of the flag ledger
        // synchronously, with no amendment pseudo-transactions until the next round.
        let expected_tx_set_id = Hash256::ZERO;
        let ct_256 = base_ct + 256 * 10;
        for idx in [0usize, 1, 2, 3, 5] {
            let (pk, sk) = &keys[idx];
            let amends = if idx == 5 {
                None
            } else {
                Some(vec![target_amendment])
            };
            let payload = ValidationPayload {
                ledger_seq: 255,
                ledger_hash: hdr_255_hash,
                signing_time: now_s,
                is_full: true,
                consensus_hash: Some(Hash256::ZERO),
                close_time: Some(ct_255),
                cookie: Some(1),
                validated_hash: None,
                load_fee: None,
                server_version: None,
                base_fee_drops: None,
                reserve_base_drops: None,
                reserve_increment_drops: None,
                amendments: amends,
            };
            let signed_val = SignedValidation::build_and_sign(&payload, pk, sk).unwrap();
            rt.handle_peer_message(
                PeerId(100 + idx as u64),
                *pk,
                PeerMessage::Validation(TMValidation {
                    validation: signed_val.raw_bytes,
                    checked_signature: Some(true),
                    hops: Some(0),
                    sig_preverified: false,
                }),
            )
            .await;

            let prop_256 = Proposal {
                node_id: pk.node_id(),
                prev_ledger: hdr_255_hash,
                position: expected_tx_set_id,
                propose_seq: 0,
                close_time: ct_256,
                time_seen: now_s,
            };
            let signed_prop_256 = PeerProposal::sign_new(prop_256, pk, sk).unwrap();
            rt.handle_peer_message(
                PeerId(100 + idx as u64),
                *pk,
                PeerMessage::ProposeSet(TMProposeSet {
                    propose_seq: 0,
                    current_tx_hash: expected_tx_set_id,
                    node_pub_key: pk.as_bytes().to_vec(),
                    close_time: ct_256,
                    signature: signed_prop_256.signature,
                    previous_ledger: hdr_255_hash,
                    checked_signature: Some(true),
                    added_transactions: Vec::new(),
                    removed_transactions: Vec::new(),
                    hops: Some(0),
                    sig_preverified: false,
                }),
            )
            .await;
        }

        assert_eq!(rt.engine.phase(), ConsensusPhase::Processing);
        assert_eq!(
            rt.engine
                .validation_tracker()
                .voting_validations(&hdr_255_hash, 255)
                .count(),
            5,
            "only the 5 peer votes should be recorded prior to CloseLedger(255)"
        );

        // Execute V4's CloseLedger(255) completion, then drive the next tick to advance Open -> Establish.
        rt.process_actions(vec![close_255_action]).await;
        rt.on_tick().await;

        assert_eq!(
            rt.engine.phase(),
            ConsensusPhase::Establish,
            "5 peer ProposeSet(256) must advance V4 Open -> Establish on the next tick"
        );
        assert_eq!(
            rt.engine
                .validation_tracker()
                .voting_validations(&hdr_255_hash, 255)
                .count(),
            6,
            "V4 self-vote must remain available for the flag-plus-one round"
        );
        let prop_256_broadcast = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(ev) = obs_rx.recv().await {
                if let OverlayEvent::Message {
                    message: PeerMessage::ProposeSet(p),
                    ..
                } = ev
                {
                    if p.previous_ledger == hdr_255_hash {
                        return p;
                    }
                }
            }
            panic!("observer overlay closed before receiving V4 BroadcastProposal(256)");
        })
        .await
        .expect("timed out waiting for V4 BroadcastProposal(256)");

        assert_eq!(prop_256_broadcast.current_tx_hash, expected_tx_set_id);

        obs_overlay.shutdown().await;
        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn offloop_close_ledger_commits_via_channel_and_advances_round() {
        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let (close_tx, close_rx) = mpsc::channel(4);
        rt.close_tx = Some(close_tx);
        rt.close_rx = close_rx;

        let dst = Seed::from_passphrase("dst-offloop-close")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        let (id1, raw1) = make_signed_payment("masterpassphrase", dst, 20_000_000, 1);
        let (id_future, raw_future) = make_signed_payment("masterpassphrase", dst, 10_000_000, 50);

        let (acct1, seq1) = tx_account_seq(&deserialize(&raw1).unwrap());
        let (acct_f, seq_f) = tx_account_seq(&deserialize(&raw_future).unwrap());
        rt.insert_deferred_tx(id1, raw1.clone(), acct1, seq1);
        rt.insert_deferred_tx(id_future, raw_future.clone(), acct_f, seq_f);
        rt.engine.submit_open_tx(raw1).unwrap();
        rt.engine.submit_open_tx(raw_future).unwrap();

        let now_s = rt.now_s();
        let actions = rt.engine.simulate(now_s, 1_000, Some(100));
        assert_eq!(rt.engine.phase(), ConsensusPhase::Processing);
        assert_eq!(rt.ledger_mgr.lcl().0, 1);

        // Phase 1: process_actions dispatches CloseLedger off-loop and returns immediately.
        rt.process_actions(actions).await;
        assert!(rt.close_in_flight);
        assert_eq!(rt.engine.phase(), ConsensusPhase::Processing);
        assert_eq!(rt.ledger_mgr.lcl().0, 1);

        // Phase 2: receive off-loop close result and commit on-loop.
        let completed = tokio::time::timeout(Duration::from_secs(5), rt.close_rx.recv())
            .await
            .expect("timed out waiting for off-loop CloseLedger result")
            .expect("close_rx closed unexpectedly");
        rt.handle_closed_ledger(completed).await;

        assert!(!rt.close_in_flight);
        assert_eq!(rt.ledger_mgr.lcl().0, 2);
        assert_eq!(rt.engine.phase(), ConsensusPhase::Open);
        assert_eq!(rt.engine.prev_ledger().ledger_seq, 2);
        assert!(!rt.deferred_txs.contains_key(&id1));
        assert!(!rt.deferred_txs.contains_key(&id_future));
        assert!(rt.held_txs.contains_key(&id_future));

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn refresh_validator_list_sets_empty_filter_when_non_standalone_and_keys_empty() {
        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();
        rt.static_unl.clear();
        rt.refresh_validator_list();

        let (peer_pk, peer_sk) = Seed::from_passphrase("untrusted-peer-l2")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut peer_cfg =
            OverlayConfig::new(peer_pk, peer_sk.clone(), "127.0.0.1:0".parse().unwrap());
        peer_cfg.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
        let (peer_overlay, mut peer_rx) = OverlayManager::start(peer_cfg).await.unwrap();
        peer_overlay.connect(rt.overlay.local_addr()).await.unwrap();

        let rt_peer_id = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(OverlayEvent::PeerConnected(info)) = peer_rx.recv().await {
                    break info.id;
                }
            }
        })
        .await
        .unwrap();

        // Send a signed proposal + signed validation from an untrusted key, followed by a
        // StatusChange sentinel. With Some(HashSet::new()), the peer reader must drop both
        // untrusted consensus frames before forwarding them to rt.overlay_rx.
        let now_s = rt.now_s();
        let prop = Proposal {
            node_id: peer_pk.node_id(),
            prev_ledger: Hash256([1u8; 32]),
            position: Hash256([2u8; 32]),
            propose_seq: 0,
            close_time: now_s,
            time_seen: now_s,
        };
        let signed_prop = PeerProposal::sign_new(prop, &peer_pk, &peer_sk).unwrap();
        peer_overlay
            .send_to(
                rt_peer_id,
                &PeerMessage::ProposeSet(TMProposeSet {
                    propose_seq: 0,
                    current_tx_hash: Hash256([2u8; 32]),
                    node_pub_key: peer_pk.as_bytes().to_vec(),
                    close_time: now_s,
                    signature: signed_prop.signature,
                    previous_ledger: Hash256([1u8; 32]),
                    checked_signature: Some(true),
                    added_transactions: Vec::new(),
                    removed_transactions: Vec::new(),
                    hops: Some(0),
                    sig_preverified: false,
                }),
            )
            .await
            .unwrap();

        let val = SignedValidation::build_and_sign(
            &xrpl_consensus::ValidationPayload {
                ledger_hash: Hash256([3u8; 32]),
                ledger_seq: 2,
                signing_time: now_s,
                is_full: true,
                consensus_hash: None,
                close_time: Some(now_s),
                cookie: Some(1),
                validated_hash: None,
                load_fee: None,
                server_version: None,
                base_fee_drops: None,
                reserve_base_drops: None,
                reserve_increment_drops: None,
                amendments: None,
            },
            &peer_pk,
            &peer_sk,
        )
        .unwrap();
        peer_overlay
            .send_to(
                rt_peer_id,
                &PeerMessage::Validation(TMValidation {
                    validation: val.to_bytes().to_vec(),
                    checked_signature: Some(true),
                    hops: Some(0),
                    sig_preverified: false,
                }),
            )
            .await
            .unwrap();

        peer_overlay
            .send_to(
                rt_peer_id,
                &PeerMessage::StatusChange(TMStatusChange {
                    new_status: Some(NodeStatus::NsMonitoring),
                    new_event: None,
                    ledger_seq: Some(1),
                    ledger_hash: None,
                    ledger_hash_previous: None,
                    network_time: None,
                    first_seq: None,
                    last_seq: None,
                }),
            )
            .await
            .unwrap();

        let mut saw_consensus = false;
        let saw_status = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(ev) = rt.overlay_rx.recv().await {
                if let OverlayEvent::Message { message, .. } = ev {
                    match message {
                        PeerMessage::ProposeSet(_) | PeerMessage::Validation(_) => {
                            saw_consensus = true;
                        }
                        PeerMessage::StatusChange(_) => return true,
                        _ => {}
                    }
                }
            }
            false
        })
        .await
        .unwrap();
        assert!(saw_status);
        assert!(
            !saw_consensus,
            "non-standalone node with empty trusted_signers must drop untrusted proposals/validations at peer edge"
        );

        peer_overlay.shutdown().await;
        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn validation_broadcasts_before_closed_ledger_disk_persistence_and_durable_lag_tracks_persist(
    ) {
        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        // Connect a peer overlay to observe outbound wire message ordering (`TMValidation`
        // before `TMStatusChange`) while holding the `PreparedLedgerStore` job unpersisted.
        let (peer_pk, peer_sk) = Seed::from_passphrase("val-before-persist-peer")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut peer_cfg = OverlayConfig::new(peer_pk, peer_sk, "127.0.0.1:0".parse().unwrap());
        peer_cfg.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
        let (peer_overlay, mut peer_rx) = OverlayManager::start(peer_cfg).await.unwrap();
        peer_overlay.connect(rt.overlay.local_addr()).await.unwrap();
        let _connected = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(ev) = rt.overlay_rx.recv().await {
                if let OverlayEvent::PeerConnected(info) = ev {
                    return info.id;
                }
            }
            panic!("overlay_rx closed");
        })
        .await
        .expect("peer connect timeout");

        // Wire a manual `store_tx` channel so `job.persist()` is NOT executed until we
        // explicitly pull and run it below.
        let (store_tx, store_work_rx) = std::sync::mpsc::sync_channel(8);
        rt.store_tx = Some(store_tx);

        let now_s = rt.now_s();
        let actions = rt.engine.simulate(now_s, 1_000, Some(100));
        assert_eq!(rt.engine.phase(), ConsensusPhase::Processing);
        rt.process_actions(actions).await;

        // Before `job.persist()` has even started, `TMValidation` must already be on the wire
        // and arrive BEFORE `TMStatusChange`.
        let mut wire_order: Vec<&'static str> = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(ev) = peer_rx.recv().await {
                if let OverlayEvent::Message { message, .. } = ev {
                    match message {
                        PeerMessage::Validation(_) => {
                            wire_order.push("validation");
                        }
                        PeerMessage::StatusChange(_) => {
                            wire_order.push("status");
                            if wire_order.contains(&"validation") {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
        })
        .await
        .expect("timed out waiting for TMValidation + TMStatusChange on wire");
        assert_eq!(
            wire_order.first().copied(),
            Some("validation"),
            "TMValidation must flush on wire before TMStatusChange and before disk persist: {wire_order:?}"
        );

        // The closed-ledger disk persist job is still queued (unpersisted) in `store_work_rx`.
        let (closed_hash, closed_seq, job) = store_work_rx
            .try_recv()
            .expect("closed ledger persist job should be queued after validation broadcast");
        assert_eq!(closed_seq, 2);

        // Durable tip must NOT advance ahead of persistence (`validated_durable_lag_ledgers == 1`).
        let (validated_seq, _) = rt.ledger_mgr.validated();
        let (durable_seq_before, _) = rt.ledger_mgr.durable_validated();
        assert_eq!(validated_seq, 2);
        assert_eq!(
            durable_seq_before, 1,
            "durable_validated must not advance before closed ledger persistence succeeds"
        );
        assert_eq!(validated_seq.saturating_sub(durable_seq_before), 1);

        // Now complete disk persistence and notify the runtime; durable lag drops to 0.
        let kind = job.kind;
        let persisted = job.persist().expect("closed ledger persist");
        rt.handle_stored_ledger((kind, closed_hash, closed_seq, Ok(persisted)))
            .await;

        let (durable_seq_after, _) = rt.ledger_mgr.durable_validated();
        assert_eq!(durable_seq_after, 2);
        assert_eq!(validated_seq.saturating_sub(durable_seq_after), 0);

        peer_overlay.shutdown().await;
        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn flush_store_queue_on_disconnect_preserves_durability_barrier() {
        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        // Wire a 1-slot channel and saturate it so the closed ledger job queues into
        // `pending_store_queue`, then drop the receiver to simulate a crashed writer thread.
        let (store_tx, store_work_rx) = std::sync::mpsc::sync_channel(0);
        rt.store_tx = Some(store_tx);

        let now_s = rt.now_s();
        let actions = rt.engine.simulate(now_s, 1_000, Some(100));
        rt.process_actions(actions).await;

        assert_eq!(
            rt.pending_store_queue.len(),
            1,
            "closed ledger persist job should be buffered in pending_store_queue when store_tx is full"
        );
        let (validated_seq, _) = rt.ledger_mgr.validated();
        let (durable_before, _) = rt.ledger_mgr.durable_validated();
        assert_eq!(validated_seq, 2);
        assert_eq!(durable_before, 1);

        let validated_dat_path = db_dir.join("validated.dat");
        let validated_dat_before = std::fs::read(&validated_dat_path).ok();

        // Simulate ledger-writer exit/panic and run the 50ms flush tick.
        drop(store_work_rx);
        rt.flush_store_queue();

        let (durable_after, _) = rt.ledger_mgr.durable_validated();
        assert_eq!(
            durable_after, 1,
            "flush_store_queue must NOT advance durable_validated when ledger-writer disconnects"
        );
        assert!(
            rt.store_tx.is_none(),
            "store_tx should be cleared after disconnect"
        );
        assert!(
            rt.pending_store_queue.is_empty(),
            "pending_store_queue should be cleared after disconnect"
        );
        assert_eq!(
            std::fs::read(&validated_dat_path).ok(),
            validated_dat_before,
            "validated.dat must remain unchanged when writer disconnects"
        );

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn bonneville_account_info_does_not_block_consensus_loop_while_flat_lock_held() {
        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();
        let flat = rt
            .ledger_mgr
            .flat_state()
            .expect("standalone test runtime must have Bonneville FlatState");

        // Hold flat_lock on a background thread until we signal release.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _guard = flat.lock().unwrap();
            let _ = locked_tx.send(());
            let _ = release_rx.recv();
        });
        locked_rx.recv().unwrap();

        let genesis_addr = crate::ledger_store::genesis_account_id().to_base58();
        let (ai_tx, ai_rx) = tokio::sync::oneshot::channel();
        rt.handle_command(NodeCommand::AccountInfo {
            params: json!({ "account": genesis_addr, "ledger_index": 1 }),
            reply: ai_tx,
        })
        .await;

        // Consensus loop must remain immediately responsive to subsequent commands.
        let (lc_tx, lc_rx) = tokio::sync::oneshot::channel();
        rt.handle_command(NodeCommand::LedgerCurrent(lc_tx)).await;
        let lc_res = lc_rx.await.unwrap().unwrap();
        assert_eq!(lc_res["status"], "success");

        // Release flat_lock and verify the off-loop AccountInfo completes cleanly.
        let _ = release_tx.send(());
        holder.join().unwrap();
        let ai_res = ai_rx.await.unwrap().unwrap();
        assert_eq!(ai_res["status"], "success");
        assert_eq!(ai_res["ledger_index"], 1);

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn open_ledger_rpc_dispatches_off_loop_with_exact_parity() {
        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        // Populate open_view with a signed payment so expand: true exercises formatting.
        let dest = xrpl_crypto::AccountId::from_bytes([0x22; 20]);
        let (_, raw) = make_signed_payment("masterpassphrase", dest, 10_000_000, 1);
        let sub = rt
            .handle_submit_rpc(&json!({ "tx_blob": hex::encode_upper(&raw) }))
            .await
            .unwrap();
        assert_eq!(sub["engine_result"], "tesSUCCESS");

        let params = json!({
            "ledger_index": "current",
            "transactions": true,
            "expand": true
        });
        let expected = rt.handle_ledger_rpc(&params).unwrap();

        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        rt.handle_command(NodeCommand::Ledger {
            params,
            reply: reply_tx,
        })
        .await;
        let actual = reply_rx.await.unwrap().unwrap();
        assert_eq!(actual, expected);
        assert_eq!(actual["ledger"]["closed"], Value::Bool(false));
        assert_eq!(
            actual["ledger"]["transactions"].as_array().unwrap().len(),
            1
        );

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn node_command_tx_never_returns_unvalidated_ledger_as_validated() {
        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        // Close ledger 2 with a signed payment so it is in `seq_to_hash` and `tx_store`,
        // but NOT validated, and clear `validated_seqs` so no ledgers are validated.
        let dest = xrpl_crypto::AccountId::from_bytes([0x44; 20]);
        let (tx_hash, raw) = make_signed_payment("masterpassphrase", dest, 10_000_000, 1);
        let mut tx_set = xrpl_consensus::TxSet::new();
        tx_set.insert(tx_hash, raw.clone()).unwrap();
        let req = xrpl_consensus::CloseLedgerRequest {
            parent_header: rt.ledger_mgr.get_header(&rt.ledger_mgr.lcl().1).unwrap(),
            tx_set,
            ordered_txs: vec![xrpl_consensus::OrderedTx {
                tx_id: tx_hash,
                account_key: [0u8; 32],
                seq_proxy: xrpl_consensus::SeqProxy::seq(1),
                raw_tx: raw,
                decoded_tx: None,
            }],
            close_time: 120,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let closed = rt.ledger_mgr.close_ledger(&req).unwrap();
        assert_eq!(closed.ledger_seq, 2);
        rt.ledger_mgr.clear_validated_for_test();
        assert_eq!(rt.ledger_mgr.validated_seq_bounds(), (0, 0));

        // 1) Ranged lookup by tx hash must return txnNotFound + searched_all: false.
        let (tx1, rx1) = tokio::sync::oneshot::channel();
        rt.handle_command(NodeCommand::Tx {
            params: json!({
                "transaction": tx_hash.to_string(),
                "min_ledger": 2,
                "max_ledger": 2,
            }),
            reply: tx1,
        })
        .await;
        let res1 = rx1.await.unwrap().unwrap();
        assert_eq!(res1["error"], "txnNotFound");
        assert_eq!(res1["searched_all"], false);
        assert_ne!(res1.get("validated"), Some(&Value::Bool(true)));

        // 2) CTID matching unvalidated ledger 2 with range must return txnNotFound + searched_all: false.
        let ctid = format!("{:016X}", (0xCu64 << 60) | (2u64 << 32));
        let (tx2, rx2) = tokio::sync::oneshot::channel();
        rt.handle_command(NodeCommand::Tx {
            params: json!({
                "ctid": ctid,
                "min_ledger": 2,
                "max_ledger": 2,
            }),
            reply: tx2,
        })
        .await;
        let res2 = rx2.await.unwrap().unwrap();
        assert_eq!(res2["error"], "txnNotFound");
        assert_eq!(res2["searched_all"], false);
        assert_ne!(res2.get("validated"), Some(&Value::Bool(true)));

        // 3) CTID without range must fail with txnNotFound error.
        let (tx3, rx3) = tokio::sync::oneshot::channel();
        rt.handle_command(NodeCommand::Tx {
            params: json!({ "ctid": ctid }),
            reply: tx3,
        })
        .await;
        let err3 = rx3
            .await
            .unwrap()
            .expect_err("unvalidated CTID must fail with txnNotFound");
        assert_eq!(err3.error, "txnNotFound");

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn establish_phase_admits_sequential_same_account_txs_with_offloop_preverify() {
        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let dst = Seed::from_passphrase("dst-establish-seq")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        // Transition consensus engine into Establish phase.
        let now_s = rt.now_s();
        let _ = rt.engine.timer_entry(now_s + 25, 25_000);
        assert_eq!(rt.engine.phase(), ConsensusPhase::Establish);

        let rules = rt.open_view.rules().clone();
        let mut ids = Vec::new();
        for seq in 1..=3u32 {
            let (id, raw) = make_signed_payment("masterpassphrase", dst, 10_000_000, seq);
            let params = json!({ "tx_blob": hex::encode_upper(&raw) });
            let preverified =
                crate::rpc::handlers::decode_and_preverify_submit(&params, Some(rules.clone()))
                    .unwrap();
            assert!(
                preverified.preverified_rules.is_some(),
                "valid signature must preverify off-loop"
            );
            let res = rt.handle_submit_preverified(preverified).await.unwrap();
            assert_eq!(
                res["engine_result"], "tesSUCCESS",
                "seq={seq} must not bounce on terPRE_SEQ during Establish"
            );
            assert_eq!(res["applied"], true);
            assert!(rt.deferred_txs.contains_key(&id));
            ids.push(id);
        }

        // Explicitly corrupt `TxnSignature` and reserialize so decoding always succeeds.
        let (_, good_raw4) = make_signed_payment("masterpassphrase", dst, 10_000_000, 4);
        let mut bad_obj = deserialize(&good_raw4).unwrap();
        let mut sig_bytes = bad_obj.get_vl(&sf::TXN_SIGNATURE).unwrap().to_vec();
        sig_bytes[0] ^= 0xFF;
        let _ = bad_obj.set_vl(sf::TXN_SIGNATURE, sig_bytes);
        let bad_raw = xrpl_codec::serialize(&bad_obj).unwrap();
        let bad_params = json!({ "tx_blob": hex::encode_upper(&bad_raw) });
        let bad_pre =
            crate::rpc::handlers::decode_and_preverify_submit(&bad_params, Some(rules)).unwrap();
        assert!(
            bad_pre.preverified_rules.is_none(),
            "corrupted TxnSignature must never get preverified_rules"
        );
        let res = rt.handle_submit_preverified(bad_pre).await.unwrap();
        assert_ne!(res["engine_result"], "tesSUCCESS");
        assert_eq!(res["applied"], false);

        // Close ledger 2 (empty frozen Establish tx_set), advance to ledger 3 Open, and verify
        // all 3 sequential Establish-admitted txs replay cleanly onto the new OpenView & tx_set.
        let close_actions = rt.engine.simulate(now_s + 26, 26_000, Some(100));
        let req = close_actions
            .into_iter()
            .find_map(|a| match a {
                ConsensusAction::CloseLedger(r) => Some(r),
                _ => None,
            })
            .expect("expected CloseLedger");
        let closed = rt.ledger_mgr.close_ledger(&req).unwrap();
        let _ = rt
            .engine
            .on_ledger_closed(now_s + 26, 26_000, closed.clone())
            .unwrap();
        let _ = rt
            .engine
            .start_round(now_s + 26, 26_000, closed.hash256(), closed, &[], true);
        assert_eq!(rt.engine.phase(), ConsensusPhase::Open);

        let _ = rt.sync_open_view_to_engine();
        for id in ids {
            assert!(rt.deferred_txs.contains_key(&id));
        }
        assert_eq!(rt.engine.open_tx_count(), 3);
        let genesis_acct = Seed::from_passphrase("masterpassphrase")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();
        let acct_seq = rt
            .open_view
            .read(&xrpl_tx_engine::Keylet::account(&genesis_acct))
            .unwrap()
            .unwrap()
            .get_u32(&sf::SEQUENCE)
            .unwrap();
        assert_eq!(
            acct_seq, 4,
            "replayed seq 1..=3 must advance account sequence to 4"
        );

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn overlay_event_queues_enforce_hard_byte_caps() {
        let mut rt = build_test_runtime(false).await;
        let (pk, _) = Seed::from_passphrase("byte-cap-peer")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        // Build a ~1 MiB Transactions batch (32 txs x 32 KiB each).
        let make_large_batch = |tag: u8| -> OverlayEvent {
            let txs = (0..32)
                .map(|i| TMTransaction {
                    raw_transaction: vec![tag.wrapping_add(i as u8); 32 * 1024],
                    status: TransactionStatus::TsNew,
                    receive_timestamp: None,
                    deferred: None,
                })
                .collect();
            OverlayEvent::Message {
                peer_id: PeerId(1),
                public_key: pk,
                message: PeerMessage::Transactions(xrpl_overlay::TMTransactions {
                    transactions: txs,
                }),
            }
        };

        // Enqueue 64 x ~1 MiB batches into bulk queue (would be ~64 MiB uncapped).
        for i in 0..64u8 {
            rt.classify_overlay_event(make_large_batch(i));
        }
        assert!(
            rt.bulk_overlay_queue.queued_bytes() <= MAX_BULK_OVERLAY_QUEUE_BYTES,
            "bulk queue must stay within byte cap (got {})",
            rt.bulk_overlay_queue.queued_bytes()
        );
        assert!(
            rt.bulk_overlay_queue.len() < 32,
            "excess batches must be dropped once 28 MiB cap is reached"
        );
        assert!(
            rt.rpc_metrics
                .overlay_bulk_dropped_total
                .load(Ordering::Relaxed)
                > 30,
            "dropped bulk batches must increment drop metric"
        );

        // Draining the queue releases tracked bytes back to 0.
        while rt.bulk_overlay_queue.pop_front().is_some() {}
        assert_eq!(rt.bulk_overlay_queue.queued_bytes(), 0);

        // Priority queue also enforces its byte cap.
        let big_prop = |tag: u8| -> OverlayEvent {
            OverlayEvent::Message {
                peer_id: PeerId(2),
                public_key: pk,
                message: PeerMessage::ProposeSet(xrpl_overlay::TMProposeSet {
                    propose_seq: u32::from(tag),
                    current_tx_hash: Hash256([tag; 32]),
                    node_pub_key: pk.as_bytes().to_vec(),
                    close_time: 100,
                    signature: vec![0u8; 72],
                    previous_ledger: Hash256([1u8; 32]),
                    added_transactions: vec![Hash256([tag; 32]); 16_384],
                    removed_transactions: Vec::new(),
                    checked_signature: None,
                    hops: None,
                    sig_preverified: false,
                }),
            }
        };
        for i in 0..32u8 {
            rt.classify_overlay_event(big_prop(i));
        }
        assert!(
            rt.consensus_overlay_queue.queued_bytes() <= MAX_CONSENSUS_OVERLAY_QUEUE_BYTES,
            "priority queue must stay within byte cap (got {})",
            rt.consensus_overlay_queue.queued_bytes()
        );
        assert!(rt.consensus_overlay_queue.len() < 32);

        rt.overlay.shutdown().await;
    }

    #[tokio::test]
    async fn submit_batch_processes_at_most_16_txs_per_turn_and_requeues_remainder() {
        let mut rt = build_test_runtime(true).await;

        let total = 40usize;
        let items: Vec<Result<crate::rpc::handlers::PreverifiedSubmit, crate::error::RpcError>> =
            (0..total)
                .map(|i| {
                    Err(crate::error::RpcError::invalid_params(format!(
                        "bad tx {i}"
                    )))
                })
                .collect();
        let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();

        // Turn 1: processes 16, requeues 24; reply is not ready yet.
        rt.handle_command(NodeCommand::SubmitBatchPreverified {
            items,
            reply: reply_tx,
        })
        .await;
        assert!(reply_rx.try_recv().is_err());
        assert_eq!(rt.pending_submit_batches.len(), 1);
        assert_eq!(
            rt.pending_submit_batches[0].remaining.len(),
            total - TX_BATCH_SLICE_CAP
        );
        assert_eq!(
            rt.pending_submit_batches[0].results.len(),
            TX_BATCH_SLICE_CAP
        );

        // Turn 2: processes 16 more, requeues 8.
        let batch = rt.pending_submit_batches.pop_front().unwrap();
        rt.step_submit_batch(batch).await;
        assert!(reply_rx.try_recv().is_err());
        assert_eq!(rt.pending_submit_batches.len(), 1);
        assert_eq!(
            rt.pending_submit_batches[0].remaining.len(),
            total - 2 * TX_BATCH_SLICE_CAP
        );

        // Turn 3: processes final 8 and delivers the full response.
        let batch = rt.pending_submit_batches.pop_front().unwrap();
        rt.step_submit_batch(batch).await;
        assert!(rt.pending_submit_batches.is_empty());
        let resp = reply_rx.try_recv().expect("reply delivered").unwrap();
        assert_eq!(resp["total"], total);
        assert_eq!(resp["results"].as_array().unwrap().len(), total);
        assert_eq!(resp["results"][0]["error_message"], "bad tx 0");
        assert_eq!(
            resp["results"][total - 1]["error_message"],
            format!("bad tx {}", total - 1)
        );

        rt.overlay.shutdown().await;
    }

    #[tokio::test]
    async fn bulk_queue_drop_unmarks_tx_dedup_so_peer_b_can_redeliver() {
        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let (pk_a, sk_a) = Seed::from_passphrase("dedup-unmark-peer-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_b, sk_b) = Seed::from_passphrase("dedup-unmark-peer-b")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
        let mut cfg_b = OverlayConfig::new(pk_b, sk_b, "127.0.0.1:0".parse().unwrap());
        cfg_b.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
        let (peer_a, mut rx_a) = OverlayManager::start(cfg_a).await.unwrap();
        let (peer_b, mut rx_b) = OverlayManager::start(cfg_b).await.unwrap();

        let a_to_node = peer_a.connect(rt.overlay.local_addr()).await.unwrap();
        let b_to_node = peer_b.connect(rt.overlay.local_addr()).await.unwrap();
        // Wait for both peers to connect on both sides.
        let _ = tokio::time::timeout(Duration::from_secs(3), rx_a.recv()).await;
        let _ = tokio::time::timeout(Duration::from_secs(3), rx_b.recv()).await;
        let mut connected = 0usize;
        while connected < 2 {
            let ev = tokio::time::timeout(Duration::from_secs(3), rt.overlay_rx.recv())
                .await
                .expect("timeout waiting for peer connect")
                .expect("overlay closed");
            if matches!(ev, OverlayEvent::PeerConnected(_)) {
                connected += 1;
            }
        }

        // Fill bulk_overlay_queue to capacity with benign bulk events.
        let filler_pk = pk_a;
        for _ in 0..MAX_BULK_OVERLAY_QUEUE {
            let filler = OverlayEvent::Message {
                peer_id: PeerId(999),
                public_key: filler_pk,
                message: PeerMessage::Endpoints(xrpl_overlay::messages::TMEndpoints {
                    version: 2,
                    endpoints_v2: Vec::new(),
                }),
            };
            assert!(rt.bulk_overlay_queue.push_back(filler));
        }
        assert_eq!(rt.bulk_overlay_queue.len(), MAX_BULK_OVERLAY_QUEUE);

        // Peer A sends valid tx T; overlay marks T in TxDedupFilter and delivers to overlay_rx.
        let dst = Seed::from_passphrase("dst-bulk-unmark")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();
        let (tx_id, raw_tx) = make_signed_payment("masterpassphrase", dst, 20_000_000, 1);
        let tm_tx = TMTransaction {
            raw_transaction: raw_tx.clone(),
            status: TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        peer_a
            .send_to(a_to_node, &PeerMessage::Transaction(tm_tx.clone()))
            .await
            .unwrap();

        let ev_from_a = loop {
            let ev = tokio::time::timeout(Duration::from_secs(3), rt.overlay_rx.recv())
                .await
                .expect("timeout waiting for tx from peer A")
                .expect("overlay closed");
            if matches!(
                ev,
                OverlayEvent::Message {
                    message: PeerMessage::Transaction(_),
                    ..
                }
            ) {
                break ev;
            }
        };

        // classify_overlay_event drops ev_from_a because bulk_overlay_queue is full,
        // and must unmark tx_id in the overlay TxDedupFilter.
        let drops_before = rt
            .rpc_metrics
            .overlay_bulk_dropped_total
            .load(Ordering::Relaxed);
        rt.classify_overlay_event(ev_from_a);
        assert_eq!(
            rt.rpc_metrics
                .overlay_bulk_dropped_total
                .load(Ordering::Relaxed),
            drops_before + 1
        );

        // Drain bulk_overlay_queue, then have peer B relay the same tx T.
        while rt.bulk_overlay_queue.pop_front().is_some() {}
        peer_b
            .send_to(b_to_node, &PeerMessage::Transaction(tm_tx))
            .await
            .unwrap();

        let ev_from_b = loop {
            let ev = tokio::time::timeout(Duration::from_secs(3), rt.overlay_rx.recv())
                .await
                .expect("tx from peer B must not be suppressed by TxDedupFilter")
                .expect("overlay closed");
            if matches!(
                ev,
                OverlayEvent::Message {
                    message: PeerMessage::Transaction(_),
                    ..
                }
            ) {
                break ev;
            }
        };

        rt.classify_overlay_event(ev_from_b);
        let queued = rt
            .bulk_overlay_queue
            .pop_front()
            .expect("tx from peer B must be admitted to bulk_overlay_queue");
        rt.handle_overlay_event(queued).await;
        assert!(
            rt.deferred_txs.contains_key(&tx_id),
            "tx from peer B must reach handle_inbound_transaction and be deferred"
        );

        peer_a.shutdown().await;
        peer_b.shutdown().await;
        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn deferred_rebroadcast_retries_after_zero_peer_outage_then_fires_once() {
        let mut rt = build_test_runtime(false).await;
        let _db_dir = rt.cfg.resolved_node_db_path.clone();

        let dst = Seed::from_passphrase("dst-deferred-retry")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();
        let (id1, raw1) = make_signed_payment("masterpassphrase", dst, 20_000_000, 1);
        let (acct1, seq1) = tx_account_seq(&deserialize(&raw1).unwrap());
        rt.insert_deferred_tx(id1, raw1.clone(), acct1, seq1);

        let mut now_s = rt.now_s();
        // Advance 2 ledgers with ZERO connected peers and run full sync + broadcast path.
        for close_idx in 1..=DEFERRED_TX_REBROADCAST_AGE {
            let prev = rt.engine.prev_ledger().clone();
            let req = CloseLedgerRequest {
                parent_header: prev.clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: prev.close_time.saturating_add(10),
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            let closed = rt
                .ledger_mgr
                .close_ledger_with_outcome(&req)
                .unwrap()
                .header;
            rt.engine.start_round(
                now_s,
                u64::from(close_idx) * 1_000,
                closed.hash256(),
                closed,
                &[],
                true,
            );
            now_s += 10;
            let promoted = rt.sync_open_view_to_engine();
            if close_idx == DEFERRED_TX_REBROADCAST_AGE {
                assert_eq!(promoted.len(), 1);
                assert!(promoted[0].is_deferred_rebroadcast);
            }
            rt.broadcast_promoted_txs(promoted).await;
        }
        // With 0 peers, rebroadcast must NOT be consumed.
        assert!(!rt.deferred_txs[&id1].rebroadcasted);
        assert!(!rt.rebroadcasted_txs.contains(&id1));

        // Connect an eligible peer on the next ledger.
        let (pk_p, sk_p) = Seed::from_passphrase("rebroadcast-peer")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut cfg_p = OverlayConfig::new(pk_p, sk_p, "127.0.0.1:0".parse().unwrap());
        cfg_p.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
        cfg_p.txrr2_enabled = false;
        let (peer, mut peer_rx) = OverlayManager::start(cfg_p).await.unwrap();
        let _ = peer.connect(rt.overlay.local_addr()).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(3), peer_rx.recv())
            .await
            .expect("peer connected");
        // Wait for node overlay to register the peer.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while rt.overlay.peer_count().await == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(rt.overlay.peer_count().await, 1);

        // Close ledger 3: rebroadcast should succeed once and commit completion state.
        let prev = rt.engine.prev_ledger().clone();
        let req = CloseLedgerRequest {
            parent_header: prev.clone(),
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: prev.close_time.saturating_add(10),
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let closed = rt
            .ledger_mgr
            .close_ledger_with_outcome(&req)
            .unwrap()
            .header;
        rt.engine
            .start_round(now_s, 3_000, closed.hash256(), closed, &[], true);
        now_s += 10;
        let promoted = rt.sync_open_view_to_engine();
        assert_eq!(promoted.len(), 1);
        rt.broadcast_promoted_txs(promoted).await;
        assert!(rt.deferred_txs[&id1].rebroadcasted);
        assert!(rt.rebroadcasted_txs.contains(&id1));

        // Confirm the peer received the rebroadcasted transaction.
        let received = loop {
            let ev = tokio::time::timeout(Duration::from_secs(3), peer_rx.recv())
                .await
                .expect("peer should receive deferred rebroadcast")
                .expect("peer overlay closed");
            match ev {
                OverlayEvent::Message {
                    message: PeerMessage::Transaction(tx),
                    ..
                } if tx.transaction_id() == id1 => break true,
                OverlayEvent::Message {
                    message: PeerMessage::Transactions(batch),
                    ..
                } if batch
                    .transactions
                    .iter()
                    .any(|tx| tx.transaction_id() == id1) =>
                {
                    break true
                }
                _ => {}
            }
        };
        assert!(received);

        // Close ledger 4: no further rebroadcasts must be emitted.
        let prev = rt.engine.prev_ledger().clone();
        let req = CloseLedgerRequest {
            parent_header: prev.clone(),
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: prev.close_time.saturating_add(10),
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let closed = rt
            .ledger_mgr
            .close_ledger_with_outcome(&req)
            .unwrap()
            .header;
        rt.engine
            .start_round(now_s, 4_000, closed.hash256(), closed, &[], true);
        let promoted = rt.sync_open_view_to_engine();
        assert!(
            promoted.is_empty(),
            "committed deferred rebroadcast must not fire again"
        );

        peer.shutdown().await;
        rt.overlay.shutdown().await;
    }

    #[tokio::test]
    async fn deferred_tx_survives_lcl_jump_and_unblocks_seen_txs_on_expiry() {
        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let dst = Seed::from_passphrase("dst-lcl-jump-ttl")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();
        let (id1, raw1) = make_signed_payment("masterpassphrase", dst, 20_000_000, 1);

        // Admit tx through handle_inbound_transaction at LCL N.
        rt.handle_inbound_transaction(
            None,
            TMTransaction {
                raw_transaction: raw1.clone(),
                status: TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            },
        )
        .await;
        assert!(rt.deferred_txs.contains_key(&id1));
        assert!(rt.seen_txs.contains(&id1));

        // Jump directly by 8 ledgers (N -> N+8) without intermediate sync_open_view_to_engine calls.
        let mut parent = rt.engine.prev_ledger().clone();
        let mut now_s = rt.now_s();
        for _ in 0..DEFERRED_TX_TTL_LEDGERS {
            let req = CloseLedgerRequest {
                parent_header: parent.clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: parent.close_time.saturating_add(10),
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            parent = rt
                .ledger_mgr
                .close_ledger_with_outcome(&req)
                .unwrap()
                .header;
            now_s += 10;
        }
        rt.engine
            .start_round(now_s, 1_000, parent.hash256(), parent.clone(), &[], true);
        let _ = rt.sync_open_view_to_engine();
        assert!(
            rt.deferred_txs.contains_key(&id1),
            "fresh deferred tx must survive a single LCL catch-up jump of >= 8 ledgers"
        );
        assert_eq!(rt.open_view.tx_count(), 1);

        // Advance 7 more distinct LCL closes (total 8 observed LCL advances) so tx expires.
        for step in 1..DEFERRED_TX_TTL_LEDGERS {
            let req = CloseLedgerRequest {
                parent_header: parent.clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: parent.close_time.saturating_add(10),
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            parent = rt
                .ledger_mgr
                .close_ledger_with_outcome(&req)
                .unwrap()
                .header;
            now_s += 10;
            rt.engine.start_round(
                now_s,
                u64::from(step + 1) * 1_000,
                parent.hash256(),
                parent.clone(),
                &[],
                true,
            );
            let _ = rt.sync_open_view_to_engine();
        }
        assert!(
            !rt.deferred_txs.contains_key(&id1),
            "tx must expire after 8 distinct LCL advances"
        );
        assert!(
            !rt.seen_txs.contains(&id1),
            "expired tx must be removed from seen_txs"
        );

        // Re-relaying the expired tx via handle_inbound_transaction must re-admit it.
        rt.handle_inbound_transaction(
            None,
            TMTransaction {
                raw_transaction: raw1,
                status: TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            },
        )
        .await;
        assert!(
            rt.deferred_txs.contains_key(&id1),
            "re-relayed tx after TTL expiry must be re-admitted"
        );
        assert!(rt.seen_txs.contains(&id1));

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn mainnet_processing_phase_probes_without_mutating_open_view() {
        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();
        assert!(!rt.is_subsecond(), "default runtime must be Mainnet mode");

        let dst = Seed::from_passphrase("dst-mainnet-processing")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();
        let genesis_acct = Seed::from_passphrase("masterpassphrase")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        // Transition consensus engine into Processing phase (close initiated, not yet completed).
        let now_s = rt.now_s();
        let _ = rt.engine.simulate(now_s + 26, 26_000, Some(100));
        assert_eq!(rt.engine.phase(), ConsensusPhase::Processing);

        let rules = rt.open_view.rules().clone();
        let (id1, raw1) = make_signed_payment("masterpassphrase", dst, 10_000_000, 1);
        let pre1 = crate::rpc::handlers::decode_and_preverify_submit(
            &json!({ "tx_blob": hex::encode_upper(&raw1) }),
            Some(rules.clone()),
        )
        .unwrap();
        let res1 = rt.handle_submit_preverified(pre1).await.unwrap();
        assert_eq!(res1["engine_result"], "tesSUCCESS");
        assert_eq!(res1["applied"], true);
        assert!(rt.deferred_txs.contains_key(&id1));

        // On Mainnet, Processing uses engine.probe() so open_view must NOT be mutated.
        assert_eq!(rt.open_view.tx_count(), 0);
        let acct_seq = rt
            .open_view
            .read(&xrpl_tx_engine::Keylet::account(&genesis_acct))
            .unwrap()
            .unwrap()
            .get_u32(&sf::SEQUENCE)
            .unwrap();
        assert_eq!(
            acct_seq, 1,
            "Mainnet Processing submission must probe without advancing open_view AccountRoot.Sequence"
        );

        // Sequential same-account seq 2 during Processing must therefore see seq 1 (terPRE_SEQ)
        // and must not mutate open_view either.
        let (_id2, raw2) = make_signed_payment("masterpassphrase", dst, 10_000_000, 2);
        let pre2 = crate::rpc::handlers::decode_and_preverify_submit(
            &json!({ "tx_blob": hex::encode_upper(&raw2) }),
            Some(rules),
        )
        .unwrap();
        let res2 = rt.handle_submit_preverified(pre2).await.unwrap();
        assert_eq!(res2["engine_result"], "terPRE_SEQ");
        assert_eq!(res2["applied"], false);
        assert_eq!(rt.open_view.tx_count(), 0);

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn deferred_and_held_tx_pools_enforce_byte_budgets() {
        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();
        let cap = rt.effective_max_tx_pool_bytes();
        assert_eq!(cap, MAX_TX_POOL_BYTES);

        let acct = AccountId([0x11; 20]);
        let chunk_size = 1024 * 1024; // 1 MiB
        let num_chunks = cap / chunk_size;

        // Fill deferred_txs to exact byte budget.
        for i in 0..num_chunks {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert!(rt.insert_deferred_tx(
                Hash256(id),
                vec![0xAA; chunk_size],
                acct,
                SeqProxy::seq((i + 1) as u32),
            ));
        }
        assert_eq!(rt.deferred_txs.len(), num_chunks);
        assert_eq!(rt.deferred_txs_bytes, cap);

        // Next insert must be rejected by byte cap.
        let overflow_id = Hash256([0xFF; 32]);
        assert!(!rt.insert_deferred_tx(
            overflow_id,
            vec![0xBB; 1],
            acct,
            SeqProxy::seq((num_chunks + 1) as u32),
        ));
        assert!(!rt.deferred_txs.contains_key(&overflow_id));
        assert_eq!(rt.deferred_txs_bytes, cap);

        // Removing one entry frees space and keeps byte accounting exact.
        let first_id = Hash256([0u8; 32]);
        assert!(rt.remove_deferred_tx(&first_id).is_some());
        assert_eq!(rt.deferred_txs_bytes, cap - chunk_size);
        assert!(rt.insert_deferred_tx(
            overflow_id,
            vec![0xBB; 1024],
            acct,
            SeqProxy::seq((num_chunks + 1) as u32),
        ));
        assert_eq!(rt.deferred_txs_bytes, cap - chunk_size + 1024);

        rt.clear_deferred_txs();
        assert!(rt.deferred_txs.is_empty());
        assert_eq!(rt.deferred_txs_bytes, 0);

        // Fill held_txs to exact byte budget.
        for i in 0..num_chunks {
            let mut id = [0u8; 32];
            id[0] = 0x55;
            id[1..9].copy_from_slice(&(i as u64).to_be_bytes());
            assert!(rt.insert_held_tx(Hash256(id), vec![0xCC; chunk_size], 6));
        }
        assert_eq!(rt.held_txs.len(), num_chunks);
        assert_eq!(rt.held_txs_bytes, cap);

        // Next insert must be rejected by byte cap.
        let held_overflow = Hash256([0xEE; 32]);
        assert!(!rt.insert_held_tx(held_overflow, vec![0xDD; 1], 6));
        assert!(!rt.insert_held_tx_if_absent(held_overflow, vec![0xDD; 1], 6));
        assert!(!rt.held_txs.contains_key(&held_overflow));
        assert_eq!(rt.held_txs_bytes, cap);

        let mut first_held = [0u8; 32];
        first_held[0] = 0x55;
        assert!(rt.remove_held_tx(&Hash256(first_held)).is_some());
        assert_eq!(rt.held_txs_bytes, cap - chunk_size);

        rt.clear_held_txs();
        assert!(rt.held_txs.is_empty());
        assert_eq!(rt.held_txs_bytes, 0);

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn peer_transactions_sheds_when_full_or_slot_occupied_without_bad_tx_strikes() {
        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();
        let (peer_pk, _) = Seed::from_passphrase("shed-test-peer")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let peer_id = PeerId(99);

        // Case A: deferred_txs byte budget is full -> PeerMessage::Transactions sheds before
        // parallel verification and records zero bad_tx_strikes even for invalid blobs.
        let cap = rt.effective_max_tx_pool_bytes();
        let chunk = 1024 * 1024;
        for i in 0..(cap / chunk) {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert!(rt.insert_deferred_tx(
                Hash256(id),
                vec![0xAA; chunk],
                AccountId([0x22; 20]),
                SeqProxy::seq((i + 1) as u32),
            ));
        }
        assert_eq!(rt.deferred_txs_bytes, cap);

        let invalid_batch = xrpl_overlay::TMTransactions {
            transactions: (0..6u8)
                .map(|b| TMTransaction {
                    raw_transaction: vec![0xFF, b, 0x01, 0x02],
                    status: TransactionStatus::TsNew,
                    receive_timestamp: None,
                    deferred: None,
                })
                .collect(),
        };
        rt.handle_overlay_event(OverlayEvent::Message {
            peer_id,
            public_key: peer_pk,
            message: PeerMessage::Transactions(invalid_batch),
        })
        .await;
        assert!(
            !rt.peer_bad_tx_strikes.contains_key(&peer_id),
            "shedding when deferred_txs is full must not count bad_tx_strikes"
        );

        // Case B: Outside Open (Establish), a deferred_slots collision sheds AFTER decode and
        // BEFORE signature verification, recording zero bad_tx_strikes even if signatures are bad.
        rt.clear_deferred_txs();
        let now_s = rt.now_s();
        let _ = rt.engine.timer_entry(now_s + 25, 25_000);
        assert_eq!(rt.engine.phase(), ConsensusPhase::Establish);

        let dst = Seed::from_passphrase("dst-shed-slot")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();
        let (base_id, base_raw) = make_signed_payment("masterpassphrase", dst, 10_000_000, 1);
        let base_obj = deserialize(&base_raw).unwrap();
        let (acct, seq_proxy) = tx_account_seq(&base_obj);
        assert!(rt.insert_deferred_tx(base_id, base_raw, acct, seq_proxy));

        // Build 4 distinct transactions occupying the exact same (acct, seq_proxy) slot with
        // deliberately corrupted signatures.
        let mut slot_colliding = Vec::new();
        for i in 0..4u32 {
            let (_id, raw) =
                make_signed_payment("masterpassphrase", dst, 10_000_000 + u64::from(i + 1), 1);
            let mut obj = deserialize(&raw).unwrap();
            let mut sig = obj.get_vl(&sf::TXN_SIGNATURE).unwrap().to_vec();
            sig[0] ^= 0xFF;
            let _ = obj.set_vl(sf::TXN_SIGNATURE, sig);
            let bad_sig_raw = xrpl_codec::serialize(&obj).unwrap();
            slot_colliding.push(TMTransaction {
                raw_transaction: bad_sig_raw,
                status: TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            });
        }
        rt.handle_overlay_event(OverlayEvent::Message {
            peer_id,
            public_key: peer_pk,
            message: PeerMessage::Transactions(xrpl_overlay::TMTransactions {
                transactions: slot_colliding,
            }),
        })
        .await;
        assert!(
            !rt.peer_bad_tx_strikes.contains_key(&peer_id),
            "shedding on occupied deferred_slots outside Open must not count bad_tx_strikes"
        );
        assert_eq!(rt.deferred_txs.len(), 1);

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[test]
    fn adaptive_tx_cutover_and_compaction_jitter_bounds() {
        // Disabled on Mainnet (configured_cutover_ms == 0).
        assert_eq!(compute_adaptive_tx_cutover_ms(0, 3_000, &[100, 200]), 0);
        // Empty peer RTTs fall back to configured value clamped by max_safe (170 - 45 = 125).
        assert_eq!(compute_adaptive_tx_cutover_ms(95, 170, &[]), 95);
        assert_eq!(compute_adaptive_tx_cutover_ms(160, 170, &[]), 125);
        // open_floor <= 45 ms preserves full open runway by clamping cutover to 0.
        assert_eq!(compute_adaptive_tx_cutover_ms(95, 45, &[100, 150]), 0);
        assert_eq!(compute_adaptive_tx_cutover_ms(95, 30, &[]), 0);
        // 4-region 5-validator mesh [0, 97, 173, 181]: 80% quorum (4/5 = self + 3 peers) ->
        // idx 2 = 173 ms -> 173/2 + 15 = 101 ms (scales up above 95 ms floor, < 125 ms max_safe).
        assert_eq!(
            compute_adaptive_tx_cutover_ms(95, 170, &[0, 97, 173, 181]),
            101
        );
        // Single slow/malicious outlier in a 5-validator mesh (n=4) is ignored by quorum index 2.
        assert_eq!(
            compute_adaptive_tx_cutover_ms(95, 170, &[0, 97, 173, 59_000]),
            101
        );
        // Low-RTT peers cannot downgrade below the operator's configured floor (anti-Sybil).
        assert_eq!(compute_adaptive_tx_cutover_ms(95, 170, &[0, 2, 4, 6]), 95);
        // Lower configured floor (40 ms) scales up cleanly when WAN RTT rises.
        assert_eq!(
            compute_adaptive_tx_cutover_ms(40, 170, &[0, 97, 173, 181]),
            101
        );
        // Extreme RTTs across quorum -> clamped to preserve 45 ms live open runway (170 - 45 = 125 ms).
        assert_eq!(
            compute_adaptive_tx_cutover_ms(95, 170, &[500, 900, 1_200, 5_000]),
            125
        );
        // High configured cutover (160 ms on 170 ms open_floor) is strictly clamped to 125 ms.
        assert_eq!(
            compute_adaptive_tx_cutover_ms(160, 170, &[10, 20, 30, 40]),
            125
        );

        // Compaction jitter stays strictly within [300s, 420s).
        for salt in [b"node0".as_slice(), b"node1", b"node2", b"node3", b"node4"] {
            let d = next_compaction_check_interval(salt);
            assert!(d >= Duration::from_secs(BONNEVILLE_COMPACTION_CHECK_INTERVAL_S));
            assert!(
                d < Duration::from_secs(
                    BONNEVILLE_COMPACTION_CHECK_INTERVAL_S + BONNEVILLE_COMPACTION_JITTER_MAX_S
                )
            );
        }
    }

    #[tokio::test]
    async fn adaptive_cutover_latches_only_at_new_open_round() {
        let mut rt = build_test_runtime(true).await;
        let parms = ConsensusParms {
            tx_cutover_before_close_ms: 95,
            ledger_idle_interval_ms: 10_000,
            ledger_min_close_ms: 10_000,
            ..ConsensusParms::default()
        };
        let lcl_header = rt.ledger_mgr.lcl_snapshot().unwrap().header;
        rt.engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some((rt.cfg.node_public_key, rt.cfg.node_private_key.clone())),
                parms,
                trusted_unl: vec![rt.cfg.node_public_key],
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 1,
                quorum_override: Some(1),
            },
            lcl_header,
            ripple_epoch_now_u32(),
            0,
        );
        rt.effective_tx_cutover_ms = 105;
        rt.pending_tx_cutover_ms = 125;
        // Backdate refresh timer and drive on_tick() mid-round: pending refreshes to 95 ms
        // (empty peers -> configured floor), while effective_tx_cutover_ms stays latched at 105 ms.
        rt.last_cutover_refresh =
            Instant::now() - Duration::from_secs(ADAPTIVE_CUTOVER_REFRESH_INTERVAL_S + 1);
        rt.on_tick().await;
        assert_eq!(rt.pending_tx_cutover_ms, 95);
        assert_eq!(rt.effective_tx_cutover_ms, 105);

        // Entering a new Open round via sync_open_view_to_engine latches pending (95) -> effective.
        assert!(matches!(rt.engine.phase(), ConsensusPhase::Open));
        let _ = rt.sync_open_view_to_engine();
        assert_eq!(rt.effective_tx_cutover_ms, 95);

        // Transition engine out of Open (into Establish) and verify sync_open_view_to_engine
        // does not alter effective_tx_cutover_ms outside the Open phase.
        let _ = rt.engine.timer_entry(ripple_epoch_now_u32() + 20, 20_000);
        assert!(!matches!(rt.engine.phase(), ConsensusPhase::Open));
        rt.pending_tx_cutover_ms = 120;
        let _ = rt.sync_open_view_to_engine();
        assert_eq!(rt.effective_tx_cutover_ms, 95);
        rt.overlay.shutdown().await;
    }

    #[tokio::test]
    async fn deferred_capacity_and_slot_drops_unmark_wire_dedup_filter() {
        let mut rt = build_test_runtime(false).await;

        // Connect two peers (peer A and peer B) to the validator's overlay.
        let (pk_a, sk_a) = Seed::from_passphrase("cap-drop-peer-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
        cfg_a.txrr2_enabled = false;
        let (peer_a, mut rx_a) = OverlayManager::start(cfg_a).await.unwrap();

        let (pk_b, sk_b) = Seed::from_passphrase("cap-drop-peer-b")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut cfg_b = OverlayConfig::new(pk_b, sk_b, "127.0.0.1:0".parse().unwrap());
        cfg_b.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
        cfg_b.txrr2_enabled = false;
        let (peer_b, mut rx_b) = OverlayManager::start(cfg_b).await.unwrap();

        let a_to_node = peer_a.connect(rt.overlay.local_addr()).await.unwrap();
        let b_to_node = peer_b.connect(rt.overlay.local_addr()).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(3), rx_a.recv())
            .await
            .expect("peer A connected");
        let _ = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("peer B connected");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while rt.overlay.peer_count().await < 2 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(rt.overlay.peer_count().await, 2);

        // Case A: Fill deferred_txs to MAX_OPEN_TXS so handle_inbound_transaction drops tx T.
        for i in 0..MAX_OPEN_TXS {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            let mut acct = [0u8; 20];
            acct[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            assert!(rt.insert_deferred_tx(
                Hash256(id),
                vec![0xAA; 16],
                AccountId(acct),
                SeqProxy::seq(1),
            ));
        }
        assert_eq!(rt.deferred_txs.len(), MAX_OPEN_TXS);

        let dst = Seed::from_passphrase("dst-cap-drop")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();
        let (tx_id, raw_tx) = make_signed_payment("masterpassphrase", dst, 20_000_000, 1);
        let tm_tx = TMTransaction {
            raw_transaction: raw_tx.clone(),
            status: TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        peer_a
            .send_to(a_to_node, &PeerMessage::Transaction(tm_tx.clone()))
            .await
            .unwrap();

        let ev_a = loop {
            let ev = tokio::time::timeout(Duration::from_secs(3), rt.overlay_rx.recv())
                .await
                .expect("timeout waiting for tx from peer A")
                .expect("overlay closed");
            if matches!(
                ev,
                OverlayEvent::Message {
                    message: PeerMessage::Transaction(_),
                    ..
                }
            ) {
                break ev;
            }
        };
        rt.handle_overlay_event(ev_a).await;
        assert!(
            !rt.deferred_txs.contains_key(&tx_id),
            "tx must be dropped when deferred_txs is full"
        );

        // Free capacity and have peer B relay T: wire dedup must have been unmarked.
        rt.clear_deferred_txs();
        peer_b
            .send_to(b_to_node, &PeerMessage::Transaction(tm_tx))
            .await
            .unwrap();

        let ev_b = loop {
            let ev = tokio::time::timeout(Duration::from_secs(3), rt.overlay_rx.recv())
                .await
                .expect("tx from peer B must not be suppressed by TxDedupFilter")
                .expect("overlay closed");
            if matches!(
                ev,
                OverlayEvent::Message {
                    message: PeerMessage::Transaction(_),
                    ..
                }
            ) {
                break ev;
            }
        };
        rt.handle_overlay_event(ev_b).await;
        assert!(
            rt.deferred_txs.contains_key(&tx_id),
            "tx from peer B must be admitted to deferred_txs after capacity frees up"
        );

        // Case B: Non-open slot collision drops tx T2 and unmarks wire dedup.
        let (tx2_id, raw_tx2) = make_signed_payment("masterpassphrase", dst, 20_000_000, 2);
        let tx2_obj = xrpl_codec::deserialize(&raw_tx2).unwrap();
        let (acct2, seq2) = tx_account_seq(&tx2_obj);
        let tm_tx2 = TMTransaction {
            raw_transaction: raw_tx2,
            status: TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        // Move engine out of Open phase and occupy (acct2, seq2) with a placeholder.
        let _ = rt.engine.timer_entry(ripple_epoch_now_u32() + 20, 20_000);
        assert!(!matches!(rt.engine.phase(), ConsensusPhase::Open));
        let placeholder_id = Hash256([0xEE; 32]);
        assert!(rt.insert_deferred_tx(placeholder_id, vec![0xBB; 16], acct2, seq2));

        peer_a
            .send_to(a_to_node, &PeerMessage::Transaction(tm_tx2.clone()))
            .await
            .unwrap();
        let ev2_a = loop {
            let ev = tokio::time::timeout(Duration::from_secs(3), rt.overlay_rx.recv())
                .await
                .expect("timeout waiting for tx2 from peer A")
                .expect("overlay closed");
            if matches!(
                ev,
                OverlayEvent::Message {
                    message: PeerMessage::Transaction(_),
                    ..
                }
            ) {
                break ev;
            }
        };
        rt.handle_overlay_event(ev2_a).await;
        assert!(!rt.deferred_txs.contains_key(&tx2_id));

        // Remove placeholder occupying the slot and have peer B relay T2.
        rt.remove_deferred_tx(&placeholder_id);
        peer_b
            .send_to(b_to_node, &PeerMessage::Transaction(tm_tx2.clone()))
            .await
            .unwrap();
        let ev2_b = loop {
            let ev = tokio::time::timeout(Duration::from_secs(3), rt.overlay_rx.recv())
                .await
                .expect("tx2 from peer B must not be suppressed by TxDedupFilter")
                .expect("overlay closed");
            if matches!(
                ev,
                OverlayEvent::Message {
                    message: PeerMessage::Transaction(_),
                    ..
                }
            ) {
                break ev;
            }
        };
        rt.handle_overlay_event(ev2_b).await;
        assert!(
            rt.deferred_txs.contains_key(&tx2_id),
            "tx2 from peer B must be admitted after slot frees up"
        );
        assert!(
            rt.seen_txs.contains(&tx2_id),
            "admitted tx2 must be tracked in seen_txs"
        );

        // Case C: Full-pool early return in PeerMessage::Transactions must NOT unmark wire dedup
        // for a tx already in seen_txs.
        let mut fill_idx = 10_000u64;
        while rt.deferred_txs.len() < MAX_OPEN_TXS {
            fill_idx += 1;
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&fill_idx.to_le_bytes());
            let mut acct = [0u8; 20];
            acct[..8].copy_from_slice(&fill_idx.to_le_bytes());
            let _ = rt.insert_deferred_tx(
                Hash256(id),
                vec![0xCC; 16],
                AccountId(acct),
                SeqProxy::seq(1),
            );
        }
        rt.handle_overlay_event(OverlayEvent::Message {
            peer_id: xrpl_overlay::PeerId(99),
            public_key: pk_a,
            message: PeerMessage::Transactions(xrpl_overlay::TMTransactions {
                transactions: vec![tm_tx2.clone()],
            }),
        })
        .await;

        // Send tx2 followed by a fresh sentinel tx3 from peer A: tx2 must remain suppressed by
        // TxDedupFilter, so the first PeerMessage::Transaction received by rt must be tx3.
        let (tx3_id, raw_tx3) = make_signed_payment("masterpassphrase", dst, 20_000_000, 3);
        let tm_tx3 = TMTransaction {
            raw_transaction: raw_tx3,
            status: TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        peer_a
            .send_to(a_to_node, &PeerMessage::Transaction(tm_tx2))
            .await
            .unwrap();
        peer_a
            .send_to(a_to_node, &PeerMessage::Transaction(tm_tx3))
            .await
            .unwrap();
        let first_tx_id = loop {
            let ev = tokio::time::timeout(Duration::from_secs(3), rt.overlay_rx.recv())
                .await
                .expect("sentinel tx3 from peer A must arrive")
                .expect("overlay closed");
            if let OverlayEvent::Message {
                message: PeerMessage::Transaction(tx_msg),
                ..
            } = ev
            {
                break tx_msg.transaction_id();
            }
        };
        assert_eq!(
            first_tx_id, tx3_id,
            "already-seen tx2 must NOT be unmarked when a full-pool PeerMessage::Transactions batch is shed"
        );

        peer_a.shutdown().await;
        peer_b.shutdown().await;
        rt.overlay.shutdown().await;
    }

    #[tokio::test]
    async fn known_deferred_rebroadcasts_do_not_starve_unrelayed_txs() {
        let mut rt = build_test_runtime(false).await;

        // Connect one peer (non-txrr2) to the validator's overlay.
        let (pk_p, sk_p) = Seed::from_passphrase("rebroadcast-starve-peer")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut cfg_p = OverlayConfig::new(pk_p, sk_p, "127.0.0.1:0".parse().unwrap());
        cfg_p.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
        cfg_p.txrr2_enabled = false;
        let (peer, mut peer_rx) = OverlayManager::start(cfg_p).await.unwrap();
        let p_to_node = peer.connect(rt.overlay.local_addr()).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(3), peer_rx.recv())
            .await
            .expect("peer connected");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while rt.overlay.peer_count().await == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(rt.overlay.peer_count().await, 1);

        let dst = Seed::from_passphrase("dst-rebroadcast-starve")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        // Send 2 low-sorting sequential payments (seq 1..=2) from `peer` so TxDedupFilter
        // marks `peer` as already holding both. We then cap each ledger's remaining
        // deferred_rebroadcast_budget to 2 so these 2 known txs fill the entire budget if
        // they are not marked completed after `all_peers_already_have`.
        const KNOWN_COUNT: usize = 2;
        let mut known_ids = Vec::with_capacity(KNOWN_COUNT);
        let mut batch_txs = Vec::with_capacity(KNOWN_COUNT);
        for seq in 1..=(KNOWN_COUNT as u32) {
            let (id, raw) = make_signed_payment("masterpassphrase", dst, 20_000_000, seq);
            known_ids.push(id);
            batch_txs.push(TMTransaction {
                raw_transaction: raw,
                status: TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            });
        }
        peer.send_to(
            p_to_node,
            &PeerMessage::Transactions(xrpl_overlay::messages::TMTransactions {
                transactions: batch_txs,
            }),
        )
        .await
        .unwrap();

        // Admit both known transactions from peer through the overlay event handler.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while rt.deferred_txs.len() < KNOWN_COUNT && tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) =
                tokio::time::timeout(Duration::from_millis(200), rt.overlay_rx.recv()).await
            {
                rt.handle_overlay_event(ev).await;
            }
            while let Some(ev) = rt.bulk_overlay_queue.pop_front() {
                rt.handle_overlay_event(ev).await;
            }
        }
        assert_eq!(rt.deferred_txs.len(), KNOWN_COUNT);

        // Defer one higher-sorting transaction (seq 3) that `peer` does NOT hold.
        let (unseen_id, unseen_raw) = make_signed_payment(
            "masterpassphrase",
            dst,
            20_000_000,
            (KNOWN_COUNT + 1) as u32,
        );
        let unseen_obj = xrpl_codec::deserialize(&unseen_raw).unwrap();
        let (unseen_acct, unseen_seq) = tx_account_seq(&unseen_obj);
        assert!(rt.insert_deferred_tx(unseen_id, unseen_raw, unseen_acct, unseen_seq));

        // Advance past DEFERRED_TX_REBROADCAST_AGE (2) and two more ledgers (< TTL 8),
        // leaving only KNOWN_COUNT rebroadcast budget slots per ledger.
        let mut now_s = rt.now_s();
        for close_idx in 1..=(DEFERRED_TX_REBROADCAST_AGE + 2) {
            let prev = rt.engine.prev_ledger().clone();
            let req = CloseLedgerRequest {
                parent_header: prev.clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: prev.close_time.saturating_add(10),
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            let closed = rt
                .ledger_mgr
                .close_ledger_with_outcome(&req)
                .unwrap()
                .header;
            let closed_seq = closed.ledger_seq;
            rt.engine.start_round(
                now_s,
                u64::from(close_idx) * 1_000,
                closed.hash256(),
                closed,
                &[],
                true,
            );
            now_s += 10;
            // Pre-charge budget so only KNOWN_COUNT slots remain for this ledger.
            rt.deferred_rebroadcast_budget = (
                closed_seq,
                MAX_DEFERRED_REBROADCAST_PER_LEDGER - KNOWN_COUNT,
            );
            let promoted = rt.sync_open_view_to_engine();
            if close_idx == DEFERRED_TX_REBROADCAST_AGE {
                assert_eq!(promoted.len(), KNOWN_COUNT);
                assert!(promoted.iter().all(|p| known_ids.contains(&p.tx_id)));
            } else if close_idx == DEFERRED_TX_REBROADCAST_AGE + 1 {
                assert_eq!(
                    promoted.len(),
                    1,
                    "known txs must not be promoted again; only the unseen tx should be promoted"
                );
                assert_eq!(promoted[0].tx_id, unseen_id);
            } else if close_idx == DEFERRED_TX_REBROADCAST_AGE + 2 {
                assert!(
                    promoted.is_empty(),
                    "neither known nor already-relayed txs should be promoted again"
                );
            }
            rt.broadcast_promoted_txs(promoted).await;
        }

        for id in &known_ids {
            assert!(
                rt.deferred_txs[id].rebroadcasted,
                "known tx must be marked completed once all connected peers already hold it"
            );
        }
        assert!(rt.deferred_txs[&unseen_id].rebroadcasted);

        // Confirm `peer` actually received the unseen transaction before TTL expiry.
        let received = loop {
            let ev = tokio::time::timeout(Duration::from_secs(3), peer_rx.recv())
                .await
                .expect("peer should receive the unseen deferred transaction")
                .expect("peer overlay closed");
            match ev {
                OverlayEvent::Message {
                    message: PeerMessage::Transaction(tx),
                    ..
                } if tx.transaction_id() == unseen_id => break true,
                OverlayEvent::Message {
                    message: PeerMessage::Transactions(batch),
                    ..
                } if batch
                    .transactions
                    .iter()
                    .any(|tx| tx.transaction_id() == unseen_id) =>
                {
                    break true;
                }
                _ => {}
            }
        };
        assert!(received);

        peer.shutdown().await;
        rt.overlay.shutdown().await;
    }

    #[test]
    fn format_validation_received_matches_rippled_ws_schema() {
        let (pk, sk) = Seed::from_passphrase("ws-val-parity")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (master_pk, _) = Seed::from_passphrase("ws-val-master")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let payload = xrpl_consensus::ValidationPayload {
            ledger_seq: 49_500,
            ledger_hash: Hash256([0xAB; 32]),
            signing_time: 851_584_120,
            is_full: true,
            consensus_hash: None,
            close_time: None,
            cookie: Some(42),
            validated_hash: Some(Hash256([0xCD; 32])),
            load_fee: Some(256),
            server_version: None,
            base_fee_drops: Some(10),
            reserve_base_drops: Some(10_000_000),
            reserve_increment_drops: Some(2_000_000),
            amendments: None,
        };
        let signed = SignedValidation::build_and_sign(&payload, &pk, &sk).unwrap();
        let json_str = format_validation_received_json(&signed, Some(&master_pk), None);
        let v: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(v["type"], "validationReceived");
        assert_eq!(v["full"], true);
        assert_eq!(v["ledger_index"], "49500");
        assert_eq!(v["ledger_hash"], hex::encode_upper([0xAB; 32]));
        assert_eq!(v["signing_time"], 851_584_120);
        assert_eq!(v["validation_public_key"], pk.to_base58());
        assert_eq!(v["master_key"], master_pk.to_base58());
        assert_eq!(v["cookie"], "42");
        assert_eq!(v["validated_hash"], hex::encode_upper([0xCD; 32]));
        assert_eq!(v["base_fee"], 10);
        assert_eq!(v["reserve_base"], 10_000_000);
        assert_eq!(v["reserve_inc"], 2_000_000);
        assert_eq!(v["load_fee"], 256);
        assert!(v["signature"].as_str().is_some_and(|s| !s.is_empty()));
        // xrpld (NetworkOPs.cpp pubValidation) always reports network_id, 0 when unset, and
        // carries the raw serialized validation as upper-hex `data`.
        assert_eq!(v["network_id"], 0);
        assert!(v["data"].as_str().is_some_and(|s| !s.is_empty()));
        // A reserved network id (<= 1024) must still be reported, not dropped.
        let json_reserved = format_validation_received_json(&signed, Some(&master_pk), Some(1000));
        let v_reserved: serde_json::Value = serde_json::from_str(&json_reserved).unwrap();
        assert_eq!(v_reserved["network_id"], 1000);
        // close_time is carried only when the validation has sfCloseTime (xrpld emits it
        // conditionally): absent above, present here.
        assert!(v["close_time"].is_null());
        let payload_ct = xrpl_consensus::ValidationPayload {
            close_time: Some(851_584_200),
            ..payload
        };
        let signed_ct = SignedValidation::build_and_sign(&payload_ct, &pk, &sk).unwrap();
        let v_ct: serde_json::Value =
            serde_json::from_str(&format_validation_received_json(&signed_ct, None, None)).unwrap();
        assert_eq!(v_ct["close_time"], 851_584_200);
    }

    #[tokio::test]
    async fn ws_validated_tx_queue_full_and_missing_ancestor_signal_gap() {
        let mut rt = build_test_runtime(true).await;
        let (work_tx, mut work_rx) = mpsc::channel::<WsTxWorkItem>(2);
        rt.ws_tx_work_tx = Some(work_tx);
        let _sub = rt.ws_streams.validated_tx_tx.subscribe();

        // Missing/uncached ledger enqueues an in-order Gap sentinel instead of silent drop.
        rt.enqueue_validated_ledgers_for_ws(Hash256([0x11; 32]), 5);
        assert!(matches!(work_rx.try_recv(), Ok(WsTxWorkItem::Gap)));
        assert!(work_rx.try_recv().is_err());

        // Unvalidated ancestor (e.g., losing local fork cached at seq N when N+1 validates)
        // must enqueue Gap and queue no ledger.
        let lcl_snap = rt.ledger_mgr.lcl_snapshot().unwrap();
        let lcl_hash = lcl_snap.header.hash256();
        let lcl_seq = lcl_snap.header.ledger_seq;
        // Close a local unvalidated ledger at lcl_seq + 1 (not marked validated).
        let unval_hdr = rt
            .ledger_mgr
            .close_ledger(&xrpl_consensus::CloseLedgerRequest {
                parent_header: lcl_snap.header.clone(),
                tx_set: xrpl_consensus::TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: lcl_snap.header.close_time + 1,
                close_time_resolution: 10,
                close_time_agreed: true,
                consensus_fail: false,
            })
            .unwrap();
        let unval_hash = unval_hdr.hash256();
        let unval_seq = unval_hdr.ledger_seq;
        rt.last_ws_streamed_validated_seq = lcl_seq;
        // Jump directly to unval_seq (which is cached in LCL but NOT validated): must enqueue Gap
        // and no ledger.
        rt.enqueue_validated_ledgers_for_ws(unval_hash, unval_seq);
        assert!(matches!(work_rx.try_recv(), Ok(WsTxWorkItem::Gap)));
        assert!(work_rx.try_recv().is_err());

        // Mark unval_seq validated, fill the 2-slot worker queue, and verify full queue sets
        // the deferred in-order pending_gap flag rather than emitting an out-of-band Gap ahead
        // of the queued ledgers.
        let _ = rt
            .ledger_mgr
            .mark_validated_deferred_io(unval_hash, unval_seq)
            .unwrap();
        rt.ws_tx_work_tx
            .as_ref()
            .unwrap()
            .try_send(WsTxWorkItem::Ledger(
                lcl_hash,
                lcl_seq,
                Arc::new(lcl_snap.tx_map.clone()),
                0,
                0,
            ))
            .unwrap();
        rt.ws_tx_work_tx
            .as_ref()
            .unwrap()
            .try_send(WsTxWorkItem::Ledger(
                lcl_hash,
                lcl_seq,
                Arc::new(lcl_snap.tx_map.clone()),
                0,
                0,
            ))
            .unwrap();
        rt.last_ws_streamed_validated_seq = lcl_seq;
        rt.enqueue_validated_ledgers_for_ws(unval_hash, unval_seq);
        assert!(rt.ws_tx_pending_gap.load(Ordering::Acquire) != 0);
        rt.overlay.shutdown().await;
    }

    #[test]
    fn extract_tx_books_preserves_direction_and_reads_affected_nodes() {
        let issuer = AccountId::from_bytes([0x33; 20]);
        let usd = xrpl_codec::Currency::from_iso("USD").unwrap();
        let usd_issue = xrpl_codec::Issue::iou(usd, issuer).unwrap();
        // Offer with TakerGets=USD, TakerPays=XRP must match a subscription for
        // taker_gets=USD, taker_pays=XRP (matching rpc.rs subscribe + offer.rs book_dir).
        let offer_gets = xrpl_codec::STAmount::iou_from_u64(5, 0, false, usd, issuer).unwrap();
        let offer_pays = xrpl_codec::STAmount::xrp(1_000_000).unwrap();

        let mut final_fields = xrpl_codec::STObject::new();
        final_fields
            .set_amount(xrpl_codec::sf::TAKER_GETS, offer_gets)
            .unwrap();
        final_fields
            .set_amount(xrpl_codec::sf::TAKER_PAYS, offer_pays)
            .unwrap();

        let mut offer_node = xrpl_codec::STObject::new();
        offer_node
            .set_u16(
                xrpl_codec::sf::LEDGER_ENTRY_TYPE,
                xrpl_codec::LedgerEntryType::Offer as u16,
            )
            .unwrap();
        offer_node
            .set_object(xrpl_codec::sf::FINAL_FIELDS, final_fields)
            .unwrap();

        let mut affected = xrpl_codec::STArray::new();
        affected
            .push(xrpl_codec::sf::MODIFIED_NODE, offer_node)
            .unwrap();
        let mut meta = xrpl_codec::STObject::new();
        meta.set_array(xrpl_codec::sf::AFFECTED_NODES, affected)
            .unwrap();

        // Transaction's own TakerGets/TakerPays (opposite side) must NOT be emitted
        // without an affected Offer node.
        let mut tx = xrpl_codec::STObject::new();
        tx.set_amount(xrpl_codec::sf::TAKER_GETS, offer_pays)
            .unwrap();
        tx.set_amount(xrpl_codec::sf::TAKER_PAYS, offer_gets)
            .unwrap();
        let empty_meta = xrpl_codec::STObject::new();
        assert!(extract_tx_books(&tx, &empty_meta).is_empty());

        let books = extract_tx_books(&tx, &meta);
        assert_eq!(books.as_ref(), &[(usd_issue, xrpl_codec::Issue::Xrp)]);
        assert!(!books.contains(&(xrpl_codec::Issue::Xrp, usd_issue)));
    }

    #[test]
    fn validated_tx_broadcast_ring_handles_4200_tx_ledger_without_lag() {
        let mut tx_map = xrpl_shamap::SHAMap::new(SHAMapKind::TransactionWithMeta);
        let acct = AccountId([0x22; 20]);
        for i in 0u32..4_200 {
            let mut tx = xrpl_codec::STObject::new();
            tx.set_u16(
                sf::TRANSACTION_TYPE,
                xrpl_codec::TransactionType::AccountSet as u16,
            )
            .unwrap();
            tx.set_account(sf::ACCOUNT, acct).unwrap();
            tx.set_u32(sf::SEQUENCE, i + 1).unwrap();
            tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
                .unwrap();
            let tx_bytes = xrpl_codec::serialize(&tx).unwrap();

            let mut meta = xrpl_codec::STObject::new();
            meta.set_u32(sf::TRANSACTION_INDEX, i).unwrap();
            meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
            let meta_bytes = xrpl_codec::serialize(&meta).unwrap();

            let mut payload = Vec::new();
            xrpl_codec::write_vl(&tx_bytes, &mut payload).unwrap();
            xrpl_codec::write_vl(&meta_bytes, &mut payload).unwrap();
            let mut key = [0u8; 32];
            key[0..4].copy_from_slice(&i.to_be_bytes());
            tx_map.insert(key, payload).unwrap();
        }

        for is_subsecond in [false, true] {
            let ws = WsBroadcastChannels::new_for_mode(is_subsecond);
            let mut rx = ws.validated_tx_tx.subscribe();
            publish_validated_txs_blocking(Hash256([0xAA; 32]), 42, &tx_map, 0, 0, &ws);
            let mut received = 0usize;
            loop {
                match rx.try_recv() {
                    Ok(ValidatedTxStreamItem::Event { .. }) => received += 1,
                    Ok(ValidatedTxStreamItem::Gap) => panic!("unexpected Gap"),
                    Err(tokio::sync::broadcast::error::TryRecvError::Empty) => break,
                    Err(tokio::sync::broadcast::error::TryRecvError::Lagged(n)) => {
                        panic!("broadcast ring lagged by {n} (is_subsecond={is_subsecond})")
                    }
                    Err(tokio::sync::broadcast::error::TryRecvError::Closed) => break,
                }
            }
            assert_eq!(received, 4_200);
        }
    }

    // xrpld NetworkOPsImp::transJson (NetworkOPs.cpp) builds the validated-transaction stream
    // event: type="transaction", validated=true, status="closed", engine_result token plus the
    // numeric engine_result_code and human engine_result_message, ledger_index, ledger_hash,
    // close_time_iso, ctid (encodeCTID of ledger seq, tx index, node network id), and
    // transaction.date (ledger close time, Ripple epoch seconds, inside the tx object).
    // Asserts each; fails on a tree missing any of them (i.e. before the stream-field change,
    // or without the transaction.date line). Network id 0 = mainnet settings.
    #[test]
    fn validated_tx_stream_event_emits_added_transaction_fields() {
        let mut tx_map = xrpl_shamap::SHAMap::new(SHAMapKind::TransactionWithMeta);
        let mut tx = xrpl_codec::STObject::new();
        tx.set_u16(
            sf::TRANSACTION_TYPE,
            xrpl_codec::TransactionType::AccountSet as u16,
        )
        .unwrap();
        tx.set_account(sf::ACCOUNT, AccountId([0x44; 20])).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        let tx_bytes = xrpl_codec::serialize(&tx).unwrap();
        let mut meta = xrpl_codec::STObject::new();
        meta.set_u32(sf::TRANSACTION_INDEX, 0).unwrap();
        meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap(); // tesSUCCESS
        let meta_bytes = xrpl_codec::serialize(&meta).unwrap();
        let mut payload = Vec::new();
        xrpl_codec::write_vl(&tx_bytes, &mut payload).unwrap();
        xrpl_codec::write_vl(&meta_bytes, &mut payload).unwrap();
        tx_map.insert([0u8; 32], payload).unwrap();

        let close_time: u32 = 800_000_000;
        let ledger_seq: u32 = 90_000_000;
        let ledger_hash = Hash256([0xAB; 32]);
        let ws = WsBroadcastChannels::new_for_mode(false);
        let mut rx = ws.validated_tx_tx.subscribe();
        publish_validated_txs_blocking(ledger_hash, ledger_seq, &tx_map, close_time, 0, &ws);

        let json = match rx.try_recv().unwrap() {
            ValidatedTxStreamItem::Event { json, .. } => json,
            ValidatedTxStreamItem::Gap => panic!("unexpected Gap"),
        };
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["type"], "transaction");
        assert_eq!(v["validated"], true);
        assert_eq!(v["status"], "closed");
        assert_eq!(v["engine_result"], "tesSUCCESS");
        assert_eq!(v["engine_result_code"], 0);
        assert_eq!(
            v["engine_result_message"],
            "The transaction was applied. Only final in a validated ledger."
        );
        assert_eq!(v["ledger_index"], ledger_seq);
        assert_eq!(v["ledger_hash"], hex::encode_upper(ledger_hash.0));
        assert_eq!(
            v["close_time_iso"],
            crate::rpc::history::ripple_epoch_to_iso(close_time)
        );
        // CTID = 0xC<<60 | ledger_seq<<32 | tx_index<<16 | network_id, upper-hex, 16 chars.
        let expected_ctid = format!("{:016X}", (0xCu64 << 60) | (u64::from(ledger_seq) << 32));
        assert_eq!(v["ctid"], expected_ctid);
        assert_eq!(v["transaction"]["date"], close_time);
        assert_eq!(v["transaction"]["hash"], hex::encode_upper([0u8; 32]));
        assert!(v.get("meta").is_some(), "validated event must carry meta");
    }

    // xrpld transJson for an unvalidated (proposed) tx: validated=false, status="proposed",
    // ledger_current_index (the open ledger), engine_result token plus numeric code and human
    // message, and NO ledger_hash / ctid (the ledger is still open, with no validated index).
    // Fails on a tree missing the status / code / message / ledger_current_index fields.
    #[test]
    fn proposed_tx_stream_event_emits_added_transaction_fields() {
        let ws = WsBroadcastChannels::new_for_mode(false);
        let mut rx = ws.proposed_tx_tx.subscribe();
        let mut tx = xrpl_codec::STObject::new();
        tx.set_u16(
            sf::TRANSACTION_TYPE,
            xrpl_codec::TransactionType::AccountSet as u16,
        )
        .unwrap();
        tx.set_account(sf::ACCOUNT, AccountId([0x44; 20])).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        format_and_send_proposed_tx(
            &ws,
            Hash256([0x11; 32]),
            &tx,
            AccountId([0x44; 20]),
            "tesSUCCESS",
            42,
        );

        let ev = rx.try_recv().unwrap();
        let v: serde_json::Value = serde_json::from_str(&ev.json).unwrap();
        assert_eq!(v["type"], "transaction");
        assert_eq!(v["validated"], false);
        assert_eq!(v["status"], "proposed");
        assert_eq!(v["engine_result"], "tesSUCCESS");
        assert_eq!(v["engine_result_code"], 0);
        assert_eq!(
            v["engine_result_message"],
            "The transaction was applied. Only final in a validated ledger."
        );
        assert_eq!(v["ledger_current_index"], 42);
        assert!(
            v.get("ledger_hash").is_none(),
            "proposed tx is in the open ledger: no ledger_hash"
        );
        assert!(
            v.get("ctid").is_none(),
            "proposed tx has no validated index: no ctid"
        );
    }

    #[tokio::test]
    async fn ws_tx_worker_emits_gap_in_order_between_queued_and_post_gap_ledgers() {
        let ws = WsBroadcastChannels::new_for_mode(true);
        let (work_tx, work_rx) = mpsc::channel::<WsTxWorkItem>(2);
        let pending_gap = Arc::new(AtomicU64::new(0));

        let make_single_tx_map = |seq: u32| {
            let mut tx_map = xrpl_shamap::SHAMap::new(SHAMapKind::TransactionWithMeta);
            let mut tx = xrpl_codec::STObject::new();
            tx.set_u16(
                sf::TRANSACTION_TYPE,
                xrpl_codec::TransactionType::AccountSet as u16,
            )
            .unwrap();
            tx.set_account(sf::ACCOUNT, AccountId([0x44; 20])).unwrap();
            tx.set_u32(sf::SEQUENCE, seq).unwrap();
            tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
                .unwrap();
            let tx_bytes = xrpl_codec::serialize(&tx).unwrap();
            let mut meta = xrpl_codec::STObject::new();
            meta.set_u32(sf::TRANSACTION_INDEX, 0).unwrap();
            meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
            let meta_bytes = xrpl_codec::serialize(&meta).unwrap();
            let mut payload = Vec::new();
            xrpl_codec::write_vl(&tx_bytes, &mut payload).unwrap();
            xrpl_codec::write_vl(&meta_bytes, &mut payload).unwrap();
            let mut key = [0u8; 32];
            key[0..4].copy_from_slice(&seq.to_be_bytes());
            tx_map.insert(key, payload).unwrap();
            Arc::new(tx_map)
        };

        // Fill the 2-slot worker queue with ledgers 101 and 102 before worker starts.
        work_tx
            .try_send(WsTxWorkItem::Ledger(
                Hash256([101; 32]),
                101,
                make_single_tx_map(101),
                0,
                0,
            ))
            .unwrap();
        work_tx
            .try_send(WsTxWorkItem::Ledger(
                Hash256([102; 32]),
                102,
                make_single_tx_map(102),
                0,
                0,
            ))
            .unwrap();
        // Queue is full for ledger 103 -> sets pending_gap (no out-of-band Gap sent yet).
        assert!(work_tx
            .try_send(WsTxWorkItem::Ledger(
                Hash256([103; 32]),
                103,
                make_single_tx_map(103),
                0,
                0,
            ))
            .is_err());
        pending_gap.store(1, Ordering::Release);

        // Fresh subscriber joins AFTER ledger 103 overflowed, BEFORE worker drains.
        let mut sub = ws.validated_tx_tx.subscribe();
        let worker = tokio::spawn(run_ws_tx_worker(
            work_rx,
            ws.clone(),
            Arc::clone(&pending_gap),
        ));

        // Enqueue ledger 104 once space opens, then close channel so worker exits.
        work_tx
            .send(WsTxWorkItem::Ledger(
                Hash256([104; 32]),
                104,
                make_single_tx_map(104),
                0,
                0,
            ))
            .await
            .unwrap();
        drop(work_tx);
        worker.await.unwrap();

        let mut seqs: Vec<Option<u32>> = Vec::new();
        while let Ok(item) = sub.try_recv() {
            match item {
                ValidatedTxStreamItem::Event { json, .. } => {
                    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
                    seqs.push(Some(v["ledger_index"].as_u64().unwrap() as u32));
                }
                ValidatedTxStreamItem::Gap => seqs.push(None),
            }
        }
        assert_eq!(
            seqs,
            vec![Some(101), Some(102), None, Some(104)],
            "Gap must appear strictly between ledger 102 and ledger 104"
        );
    }

    #[test]
    fn subsecond_mode_predicate_is_unified_across_boundary_configs() {
        let mainnet = xrpl_consensus::ConsensusParms::default();
        assert!(!is_subsecond_parms(&mainnet));

        let alphanet = xrpl_consensus::ConsensusParms {
            ledger_idle_interval_ms: 170,
            ledger_min_close_ms: 166,
            ledger_min_consensus_ms: 180,
            ..xrpl_consensus::ConsensusParms::default()
        };
        assert!(is_subsecond_parms(&alphanet));

        // 500ms close + 600ms consensus = 1,100ms >= 1,000ms -> NOT sub-second.
        let slow_close = xrpl_consensus::ConsensusParms {
            ledger_idle_interval_ms: 2_000,
            ledger_min_close_ms: 500,
            ledger_min_consensus_ms: 600,
            ..xrpl_consensus::ConsensusParms::default()
        };
        assert!(!is_subsecond_parms(&slow_close));

        // 900ms close + default 1,950ms consensus -> NOT sub-second.
        let close_900 = xrpl_consensus::ConsensusParms {
            ledger_min_close_ms: 900,
            ..xrpl_consensus::ConsensusParms::default()
        };
        assert!(!is_subsecond_parms(&close_900));

        // 200ms idle (< 1,000ms close) + 200ms consensus = 400ms < 1,000ms -> sub-second.
        let fast_idle = xrpl_consensus::ConsensusParms {
            ledger_idle_interval_ms: 200,
            ledger_min_close_ms: 1_000,
            ledger_min_consensus_ms: 200,
            ..xrpl_consensus::ConsensusParms::default()
        };
        assert!(is_subsecond_parms(&fast_idle));

        // Verify sub-second overlay tuning bounds eager fanout and scales global write budget,
        // while Mainnet defaults keep txrr2=1 enabled.
        let (pk, sk) = Seed::from_passphrase("subsec-overlay-tuning")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut overlay_cfg = OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap());
        assert!(overlay_cfg.txrr2_enabled);
        assert!(!overlay_cfg.subsecond_bulk_isolation);
        assert_eq!(overlay_cfg.write_queue_max_bytes, 16 * 1024 * 1024);
        assert_eq!(overlay_cfg.global_write_queue_max_bytes, 128 * 1024 * 1024);

        apply_subsecond_overlay_tuning(&mut overlay_cfg);
        assert!(!overlay_cfg.txrr2_enabled);
        assert!(overlay_cfg.subsecond_bulk_isolation);
        assert_eq!(overlay_cfg.tx_relay_fanout, 0);
        assert_eq!(overlay_cfg.write_queue_max_bytes, 32 * 1024 * 1024);
        assert_eq!(overlay_cfg.global_write_queue_max_bytes, 256 * 1024 * 1024);
    }

    #[tokio::test]
    async fn held_txs_per_account_cap_sig_cache_ttl_aging_and_deferred_priority() {
        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();
        let dst = Seed::from_passphrase("dst-held-cap")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        // 1. Admitting a validly signed future-sequence tx (terPRE_SEQ) must cache its verified sig.
        let (fut_id, fut_raw) = make_signed_payment("masterpassphrase", dst, 10_000_000, 50);
        let fut_obj = xrpl_codec::deserialize(&fut_raw).unwrap();
        let res = rt
            .admit_transaction(fut_id, &fut_raw, &fut_obj, ApplyFlags::NONE)
            .unwrap();
        assert!(res.ter.is_ter_retry());
        assert!(
            rt.ledger_mgr.is_sig_verified(&fut_id, rt.open_view.rules()),
            "ter-retry tx with valid signature must be cached in verified sig cache"
        );

        // 2. Per-account held_txs cap rejects entries beyond MAX_HELD_TXS_PER_ACCOUNT.
        let mut accepted = 0usize;
        for seq in 100..(100 + MAX_HELD_TXS_PER_ACCOUNT as u32 + 10) {
            let (id, raw) = make_signed_payment("masterpassphrase", dst, 10_000_000, seq);
            if rt.insert_held_tx(id, raw, 6) {
                accepted += 1;
            }
        }
        assert_eq!(accepted, MAX_HELD_TXS_PER_ACCOUNT);
        assert_eq!(rt.held_txs.len(), MAX_HELD_TXS_PER_ACCOUNT);

        // 3. Deferred transaction replays BEFORE held transactions and all held TTLs decrement.
        let (def_id, def_raw) = make_signed_payment("masterpassphrase", dst, 10_000_000, 1);
        let def_obj = xrpl_codec::deserialize(&def_raw).unwrap();
        let (def_acct, def_seq) = tx_account_seq(&def_obj);
        assert!(rt.insert_deferred_tx(def_id, def_raw.clone(), def_acct, def_seq));

        let _ = rt.sync_open_view_to_engine();
        assert!(rt.deferred_txs.contains_key(&def_id));
        assert!(rt.held_txs.values().all(|(_, ttl)| *ttl == 5));

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn drain_internal_completions_processes_compact_before_burst() {
        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        rt.compaction_in_flight = true;
        rt.compact_tx.try_send(Ok(None)).unwrap();
        // Even with queued bulk work, drain_internal_completions must clear compaction_in_flight.
        rt.drain_internal_completions().await;
        assert!(
            !rt.compaction_in_flight,
            "drain_internal_completions must process ready compact_rx completions immediately"
        );

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn tx_queue_rejection_unmarks_overlay_dedup_filter() {
        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let (pk_a, sk_a) = Seed::from_passphrase("txq-dedup-peer-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_b, sk_b) = Seed::from_passphrase("txq-dedup-peer-b")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
        let mut cfg_b = OverlayConfig::new(pk_b, sk_b, "127.0.0.1:0".parse().unwrap());
        cfg_b.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
        let (peer_a, mut rx_a) = OverlayManager::start(cfg_a).await.unwrap();
        let (peer_b, mut rx_b) = OverlayManager::start(cfg_b).await.unwrap();
        let a_to_node = peer_a.connect(rt.overlay.local_addr()).await.unwrap();
        let b_to_node = peer_b.connect(rt.overlay.local_addr()).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(3), rx_a.recv()).await;
        let _ = tokio::time::timeout(Duration::from_secs(3), rx_b.recv()).await;
        let mut connected = 0usize;
        while connected < 2 {
            let ev = tokio::time::timeout(Duration::from_secs(3), rt.overlay_rx.recv())
                .await
                .expect("timeout waiting for peer connect")
                .expect("overlay closed");
            if matches!(ev, OverlayEvent::PeerConnected(_)) {
                connected += 1;
            }
        }

        let dst = Seed::from_passphrase("dst-txq-dedup")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        // Force fee escalation with maximum_txn_per_account = 1.
        let tx_cfg = crate::config::TransactionQueueConfig {
            minimum_txn_in_ledger: 1,
            minimum_txn_in_ledger_standalone: 1,
            maximum_txn_per_account: 1,
            ..crate::config::TransactionQueueConfig::default()
        };
        rt.tx_queue = TxQueue::with_config_and_mode(true, &tx_cfg, false);

        // Apply two txs so open_view.tx_count() > target (1) and fee escalation activates.
        for seq in 1..=2u32 {
            let (id, raw) = make_signed_payment("masterpassphrase", dst, 10_000_000, seq);
            let obj = xrpl_codec::deserialize(&raw).unwrap();
            let res = rt
                .admit_transaction(id, &raw, &obj, ApplyFlags::NONE)
                .unwrap();
            assert!(res.applied);
        }

        // Fill the 1-slot per-account queue with seq 3.
        let (id3, raw3) = make_signed_payment("masterpassphrase", dst, 10_000_000, 3);
        let obj3 = xrpl_codec::deserialize(&raw3).unwrap();
        assert_eq!(
            rt.admit_transaction(id3, &raw3, &obj3, ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TerQueued
        );

        // Peer A delivers a competing seq 3 tx (same fee -> <= 125% of queued id3) ->
        // hits TelCanNotQueueFee -> must retain a short-TTL negative dedup entry (suppressing
        // immediate replays) and unmark overlay dedup once the TTL expires.
        let dst2 = Seed::from_passphrase("dst-txq-dedup-2")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();
        let (id4, raw4) = make_signed_payment("masterpassphrase", dst2, 10_000_000, 3);
        let wire_tx = TMTransaction {
            raw_transaction: raw4.clone(),
            status: TransactionStatus::TsCurrent,
            receive_timestamp: None,
            deferred: Some(false),
        };
        peer_a
            .send_to(a_to_node, &PeerMessage::Transaction(wire_tx.clone()))
            .await
            .unwrap();
        let ev_a = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(
                    ev @ OverlayEvent::Message {
                        message: PeerMessage::Transaction(_),
                        ..
                    },
                ) = rt.overlay_rx.recv().await
                {
                    break ev;
                }
            }
        })
        .await
        .expect("timeout waiting for peer A tx");
        rt.handle_overlay_event(ev_a).await;
        assert!(
            rt.is_tel_can_not_queue_deduped(&id4),
            "TelCanNotQueueFee must retain a short-TTL negative dedup entry"
        );

        // Once the short TTL elapses, pruning unmarks overlay dedup so Peer B can redeliver
        // when queue capacity frees.
        rt.prune_tel_can_not_queue_dedup_at(
            Instant::now() + TEL_CAN_NOT_QUEUE_DEDUP_TTL + Duration::from_millis(1),
        );
        assert!(!rt.is_tel_can_not_queue_deduped(&id4));

        // Free queue capacity and relay the same tx from peer B: must NOT be suppressed by dedup!
        let _ = rt.tx_queue.drain(&rt.open_view);
        peer_b
            .send_to(b_to_node, &PeerMessage::Transaction(wire_tx))
            .await
            .unwrap();
        let ev_b = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Some(ev) = rt.overlay_rx.recv().await {
                    if matches!(
                        &ev,
                        OverlayEvent::Message {
                            message: PeerMessage::Transaction(t),
                            ..
                        } if t.transaction_id() == id4
                    ) {
                        break ev;
                    }
                }
            }
        })
        .await
        .expect("peer B redelivery must reach overlay_rx after TelCanNotQueueFull unmark");
        rt.handle_overlay_event(ev_b).await;
        assert!(
            !rt.tx_queue.is_empty(),
            "redelivered tx from peer B must be queued once capacity frees"
        );

        peer_a.shutdown().await;
        peer_b.shutdown().await;
        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn tx_queue_replay_blocks_successors_and_preserves_ttl() {
        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let (pk, sk) = Seed::from_passphrase("masterpassphrase")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let dst = Seed::from_passphrase("dst-txq-blocked-succ")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        let make_fee_tx = |seq: u32, fee_drops: u64| {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
                .unwrap();
            tx.set_account(sf::ACCOUNT, pk.account_id()).unwrap();
            tx.set_account(sf::DESTINATION, dst).unwrap();
            tx.set_amount(sf::AMOUNT, STAmount::xrp(10_000_000).unwrap())
                .unwrap();
            tx.set_amount(sf::FEE, STAmount::xrp(fee_drops).unwrap())
                .unwrap();
            tx.set_u32(sf::SEQUENCE, seq).unwrap();
            tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
                .unwrap();
            sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
            let raw = serialize(&tx).unwrap();
            let id = transaction_id(&tx).unwrap();
            (id, tx, raw)
        };

        // Configure target=1 so applying 2 deferred txs activates fee escalation on open_view.
        let tx_cfg = crate::config::TransactionQueueConfig {
            minimum_txn_in_ledger: 1,
            minimum_txn_in_ledger_standalone: 1,
            ..crate::config::TransactionQueueConfig::default()
        };
        rt.tx_queue = TxQueue::with_config_and_mode(true, &tx_cfg, false);

        // Seed deferred_txs with seq=1 and seq=2 so sync_open_view_to_engine applies them and
        // escalates open_view before replaying tx_queue.
        for seq in 1..=2u32 {
            let (id, obj, raw) = make_fee_tx(seq, 10);
            let (acct, sp) = tx_account_seq(&obj);
            assert!(rt.insert_deferred_tx(id, raw, acct, sp));
        }

        // Enqueue seq=3 (low fee, fails escalation) and seq=4 (high fee, must NOT be popped or
        // TTL-burned when seq=3 is blocked).
        let (id3, obj3, raw3) = make_fee_tx(3, 10);
        let (id4, obj4, raw4) = make_fee_tx(4, 10_000_000);
        assert_eq!(
            rt.tx_queue.enqueue(&rt.open_view, id3, &obj3, raw3),
            TER::TerQueued
        );
        assert_eq!(
            rt.tx_queue.enqueue(&rt.open_view, id4, &obj4, raw4),
            TER::TerQueued
        );

        let _ = rt.sync_open_view_to_engine();

        // Neither seq=3 nor seq=4 may have been applied into deferred_txs.
        assert!(!rt.deferred_txs.contains_key(&id3));
        assert!(!rt.deferred_txs.contains_key(&id4));

        // Drain tx_queue to inspect ordering and TTLs: seq=3 first (ttl decremented to 5),
        // seq=4 second (ttl preserved at 6 — never attempted).
        let drained = rt.tx_queue.drain(&rt.open_view);
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0].0, id3);
        assert_eq!(drained[0].1.ttl, 5);
        assert_eq!(drained[1].0, id4);
        assert_eq!(drained[1].1.ttl, 6);

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn ws_tx_worker_idle_resets_continuity_when_subscriber_joins_before_dequeue() {
        let ws = WsBroadcastChannels::new();
        let (work_tx, work_rx) = mpsc::channel::<WsTxWorkItem>(8);
        let pending_gap = Arc::new(AtomicU64::new(0));

        let mut sub_a = ws.validated_tx_tx.subscribe();
        let worker = tokio::spawn(run_ws_tx_worker(
            work_rx,
            ws.clone(),
            Arc::clone(&pending_gap),
        ));

        let make_single_tx_map = |seq: u32| -> Arc<xrpl_shamap::SHAMap> {
            let mut tx_map = xrpl_shamap::SHAMap::new(SHAMapKind::TransactionWithMeta);
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
                .unwrap();
            tx.set_account(sf::ACCOUNT, AccountId([0x44; 20])).unwrap();
            tx.set_u32(sf::SEQUENCE, seq).unwrap();
            tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
            let tx_bytes = serialize(&tx).unwrap();
            let mut meta = STObject::new();
            meta.set_u32(sf::TRANSACTION_INDEX, 0).unwrap();
            meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
            let meta_bytes = serialize(&meta).unwrap();
            let mut payload = Vec::new();
            xrpl_codec::write_vl(&tx_bytes, &mut payload).unwrap();
            xrpl_codec::write_vl(&meta_bytes, &mut payload).unwrap();
            let mut key = [0u8; 32];
            key[0..4].copy_from_slice(&seq.to_be_bytes());
            tx_map.insert(key, payload).unwrap();
            Arc::new(tx_map)
        };

        // Process ledger 100 with sub_a subscribed.
        work_tx
            .send(WsTxWorkItem::Ledger(
                Hash256([100; 32]),
                100,
                make_single_tx_map(100),
                0,
                0,
            ))
            .await
            .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(3), sub_a.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(first, ValidatedTxStreamItem::Event { .. }));
        drop(sub_a);

        // Subscriber B joins BEFORE WsTxWorkItem::Idle is dequeued, while pending_gap is set.
        let mut sub_b = ws.validated_tx_tx.subscribe();
        pending_gap.store(1, Ordering::Release);
        work_tx.send(WsTxWorkItem::Idle(2)).await.unwrap();
        work_tx
            .send(WsTxWorkItem::Ledger(
                Hash256([102; 32]),
                102,
                make_single_tx_map(102),
                0,
                0,
            ))
            .await
            .unwrap();
        drop(work_tx);
        worker.await.unwrap();

        let mut received_seqs = Vec::new();
        while let Ok(item) = sub_b.try_recv() {
            match item {
                ValidatedTxStreamItem::Event { json, .. } => {
                    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
                    received_seqs.push(v["ledger_index"].as_u64().unwrap() as u32);
                }
                ValidatedTxStreamItem::Gap => {
                    panic!("sub_b must NOT receive spurious Gap after WsTxWorkItem::Idle");
                }
            }
        }
        assert_eq!(received_seqs, vec![102]);
    }

    #[tokio::test]
    async fn per_account_held_cap_and_expiry_unmark_seen_txs_dedup() {
        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();
        let dst = Seed::from_passphrase("dst-held-cap-dedup")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        // 1. Fill deferred_txs for master account with MAX_HELD_TXS_PER_ACCOUNT (32) future-seq
        // txs (seq 100..132), plus a 33rd future-seq tx (seq 200) in deferred_txs + seen_txs.
        let rules = rt.open_view.rules().clone();
        for seq in 100..(100 + MAX_HELD_TXS_PER_ACCOUNT as u32) {
            let (id, raw) = make_signed_payment("masterpassphrase", dst, 10_000_000, seq);
            let obj = xrpl_codec::deserialize(&raw).unwrap();
            let (acct, seq_proxy) = tx_account_seq(&obj);
            rt.ledger_mgr.record_verified_sig(id, &rules);
            assert!(rt.insert_deferred_tx(id, raw, acct, seq_proxy));
        }
        // Add a 33rd future-sequence tx (highest seq, processed last) in deferred_txs + seen_txs.
        let (overflow_id, overflow_raw) =
            make_signed_payment("masterpassphrase", dst, 10_000_000, 200);
        let overflow_obj = xrpl_codec::deserialize(&overflow_raw).unwrap();
        let (overflow_acct, overflow_seq) = tx_account_seq(&overflow_obj);
        rt.ledger_mgr.record_verified_sig(overflow_id, &rules);
        assert!(rt.insert_deferred_tx(overflow_id, overflow_raw, overflow_acct, overflow_seq));
        rt.seen_txs.insert(overflow_id);
        rt.rebroadcasted_txs.insert(overflow_id);

        let _ = rt.sync_open_view_to_engine();
        // The 33rd future-sequence tx hits terPRE_SEQ -> insert_held_tx_for_account fails on
        // MAX_HELD_TXS_PER_ACCOUNT -> must be removed from seen_txs and rebroadcasted_txs!
        assert!(!rt.held_txs.contains_key(&overflow_id));
        assert!(!rt.deferred_txs.contains_key(&overflow_id));
        assert!(
            !rt.seen_txs.contains(&overflow_id),
            "rejected held tx beyond per-account cap must be removed from seen_txs"
        );
        assert!(!rt.rebroadcasted_txs.contains(&overflow_id));

        // 2. Held tx with ttl == 1 expires on sync_open_view_to_engine and must clear seen_txs.
        rt.clear_held_txs();
        let (exp_id, exp_raw) = make_signed_payment("masterpassphrase", dst, 10_000_000, 300);
        assert!(rt.insert_held_tx(exp_id, exp_raw, 1));
        rt.seen_txs.insert(exp_id);
        rt.rebroadcasted_txs.insert(exp_id);

        let _ = rt.sync_open_view_to_engine();
        assert!(!rt.held_txs.contains_key(&exp_id));
        assert!(
            !rt.seen_txs.contains(&exp_id),
            "expired held tx (ttl==1) must be removed from seen_txs"
        );
        assert!(!rt.rebroadcasted_txs.contains(&exp_id));

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn open_view_snapshot_cache_cleared_on_sync_open_view() {
        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let snap = Arc::new(rt.open_view.clone());
        let weak = Arc::downgrade(&snap);
        rt.open_view_snapshot_cache = Some(CachedOpenViewSnapshot {
            key: (1u64, 1, 0, 10),
            ledger_seq: 1,
            captured_at: Instant::now(),
            view: snap,
        });
        assert!(weak.upgrade().is_some());

        let _ = rt.sync_open_view_to_engine();
        assert!(rt.open_view_snapshot_cache.is_none());
        assert!(
            weak.upgrade().is_none(),
            "sync_open_view_to_engine must drop cached Arc<OpenView>"
        );

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn subsecond_local_rpc_open_round_byte_budget_bounds_burst_and_exempts_mainnet_and_p2p() {
        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        // Mainnet mode (!is_subsecond) must never cap local RPC admission.
        assert!(!rt.is_subsecond());
        for _ in 0..20 {
            assert!(rt.try_consume_open_round_local_rpc_budget(true, 4_096));
        }

        // Sub-second mode caps local RPC admission to SUBSECOND_OPEN_ROUND_LOCAL_RPC_MAX_BYTES
        // while still exempting P2P-relayed txs (`is_local_rpc = false`).
        let parms = ConsensusParms {
            ledger_idle_interval_ms: 190,
            ledger_min_close_ms: 190,
            ledger_min_consensus_ms: 200,
            ..ConsensusParms::default()
        };
        let lcl_header = rt.ledger_mgr.lcl_snapshot().unwrap().header;
        rt.engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some((rt.cfg.node_public_key, rt.cfg.node_private_key.clone())),
                parms,
                trusted_unl: vec![rt.cfg.node_public_key],
                proposing: true,
                ..ConsensusConfig::default()
            },
            lcl_header,
            rt.now_s(),
            0,
        );
        assert!(rt.is_subsecond());
        let mut admitted = 0usize;
        for _ in 0..30 {
            if rt.try_consume_open_round_local_rpc_budget(true, 4_000) {
                admitted += 1;
            }
        }
        assert_eq!(admitted, SUBSECOND_OPEN_ROUND_LOCAL_RPC_MAX_BYTES / 4_000);
        // Once overflowed, the budget latches closed for the round so smaller txs cannot
        // overtake an earlier deferred large tx.
        assert!(!rt.try_consume_open_round_local_rpc_budget(true, 100));
        assert!(rt.try_consume_open_round_local_rpc_budget(false, 64 * 1024));

        // Advancing/syncing the open view resets the per-round byte counter.
        let _ = rt.sync_open_view_to_engine();
        assert_eq!(rt.open_round_local_rpc_admitted_bytes, 0);
        // An oversized single transaction (> round cap) still makes progress when the round
        // budget is empty, and latches closed for any subsequent transaction in that round.
        assert!(rt.try_consume_open_round_local_rpc_budget(
            true,
            SUBSECOND_OPEN_ROUND_LOCAL_RPC_MAX_BYTES + 4_096
        ));
        assert!(!rt.try_consume_open_round_local_rpc_budget(true, 100));

        // Paced backlog cap rejects overflow once unbroadcast paced bytes would exceed
        // SUBSECOND_MAX_PACED_BACKLOG_BYTES.
        rt.paced_deferred_txs_bytes = SUBSECOND_MAX_PACED_BACKLOG_BYTES;
        assert!(rt.subsecond_paced_backlog_full(true, 100));
        rt.paced_deferred_txs_bytes = 0;
        assert!(!rt.subsecond_paced_backlog_full(true, 100));

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn peer_validator_list_collection_populates_unl_without_https_egress() {
        use xrpl_codec::{serialize, serialize_for_signing, sf, STObject};
        use xrpl_crypto::{HashPrefix, KeyType, Seed};

        let mut rt = build_test_runtime(false).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let (pub_master_pk, pub_master_sk) = Seed::from_passphrase("vl-publisher-master")
            .derive_node_keypair(KeyType::Ed25519)
            .unwrap();
        let (pub_sign_pk, pub_sign_sk) = Seed::from_passphrase("vl-publisher-signing")
            .derive_node_keypair(KeyType::Ed25519)
            .unwrap();
        let (val_master_pk, _) = Seed::from_passphrase("vl-trusted-validator-1")
            .derive_node_keypair(KeyType::Ed25519)
            .unwrap();

        // Configure an unreachable HTTPS VL site with the pinned publisher master key.
        rt.cfg.validator_list = Some((
            "https://127.0.0.1:1/unreachable-vl.json".to_owned(),
            pub_master_pk,
        ));
        rt.validator_list = ValidatorList::new(Some(pub_master_pk));
        rt.static_unl.clear();
        assert!(rt
            .validator_list
            .keys(&rt.static_unl, rt.now_s())
            .is_empty());

        // Build a signed publisher manifest.
        let mut mnf = STObject::new();
        mnf.set_u32(sf::SEQUENCE, 1).unwrap();
        mnf.set_vl(sf::PUBLIC_KEY, pub_master_pk.as_bytes().to_vec())
            .unwrap();
        mnf.set_vl(sf::SIGNING_PUB_KEY, pub_sign_pk.as_bytes().to_vec())
            .unwrap();
        let mnf_payload = serialize_for_signing(&mnf).unwrap();
        let mnf_sig = pub_sign_sk
            .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&mnf_payload])
            .unwrap();
        let mnf_master_sig = pub_master_sk
            .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&mnf_payload])
            .unwrap();
        mnf.set_vl(sf::SIGNATURE, mnf_sig.as_bytes().to_vec())
            .unwrap();
        mnf.set_vl(sf::MASTER_SIGNATURE, mnf_master_sig.as_bytes().to_vec())
            .unwrap();
        let mnf_b64 = xrpl_overlay::encode_base64(&serialize(&mnf).unwrap());

        // Build a signed VL blob active at rt.now_s().
        let now_s = rt.now_s();
        let list_json = serde_json::json!({
            "sequence": 1,
            "effective": now_s.saturating_sub(60),
            "expiration": now_s.saturating_add(3600),
            "validators": [{
                "validation_public_key": hex::encode_upper(val_master_pk.as_bytes()),
            }]
        });
        let blob_raw = serde_json::to_vec(&list_json).unwrap();
        let blob_sig = pub_sign_sk.sign(KeyType::Ed25519, &blob_raw).unwrap();
        let vl_envelope = serde_json::json!({
            "version": 2,
            "manifest": mnf_b64,
            "blobs_v2": [{
                "blob": xrpl_overlay::encode_base64(&blob_raw),
                "signature": hex::encode_upper(blob_sig.as_bytes()),
            }]
        });
        let collection = vl_json_to_collection(&serde_json::to_vec(&vl_envelope).unwrap()).unwrap();

        rt.handle_overlay_event(OverlayEvent::Message {
            peer_id: PeerId(42),
            public_key: val_master_pk,
            message: PeerMessage::ValidatorListCollection(collection),
        })
        .await;

        let keys = rt.validator_list.keys(&rt.static_unl, now_s);
        assert!(
            keys.iter().any(|(m, _)| *m == val_master_pk),
            "TMValidatorListCollection from hub peer must populate UNL without HTTPS egress"
        );
        let cached_before = rt.last_vl_collection.clone();
        assert!(cached_before.is_some());

        // Sending a stale/invalid multi-blob envelope from a peer must NOT overwrite
        // `last_vl_collection` with junk blobs.
        let poisoned = xrpl_overlay::TMValidatorListCollection {
            version: 2,
            manifest: mnf_b64.into_bytes(),
            blobs: vec![
                xrpl_overlay::ValidatorBlobInfo {
                    manifest: None,
                    blob: b"bm90LWpzb24=".to_vec(),
                    signature: b"00".repeat(64),
                },
                xrpl_overlay::ValidatorBlobInfo {
                    manifest: None,
                    blob: xrpl_overlay::encode_base64(&blob_raw).into_bytes(),
                    signature: b"ff".repeat(64),
                },
            ],
        };
        rt.handle_overlay_event(OverlayEvent::Message {
            peer_id: PeerId(43),
            public_key: val_master_pk,
            message: PeerMessage::ValidatorListCollection(poisoned),
        })
        .await;
        assert_eq!(
            rt.last_vl_collection, cached_before,
            "stale/invalid multi-blob TMValidatorListCollection must not poison cached relay VL"
        );

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn ledger_validated_offloads_recent_tx_cache_insert_without_blocking_consensus_loop() {
        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let (lcl_seq, lcl_hash) = rt.ledger_mgr.lcl();
        // Ensure RecentTxCache does not already hold lcl_hash.
        assert!(!rt.recent_tx_cache.contains_ledger_for_test(&lcl_hash));

        // Hold RecentTxCache's write lock on a background OS thread.
        let cache = Arc::clone(&rt.recent_tx_cache);
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let _guard = cache.lock_write_for_test();
            let _ = locked_tx.send(());
            let _ = release_rx.recv();
        });
        locked_rx.recv().unwrap();

        // Trigger ConsensusAction::LedgerValidated: must return promptly without blocking on the lock.
        let started = Instant::now();
        rt.process_actions(vec![ConsensusAction::LedgerValidated {
            ledger_hash: lcl_hash,
            ledger_seq: lcl_seq,
        }])
        .await;
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "LedgerValidated blocked consensus loop for {:?}",
            started.elapsed()
        );

        // Release the write lock and confirm the off-loop task completes the insertion.
        let _ = release_tx.send(());
        holder.join().unwrap();
        let mut populated = false;
        for _ in 0..50 {
            if rt.recent_tx_cache.contains_ledger_for_test(&lcl_hash) {
                populated = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            populated,
            "off-loop task must populate RecentTxCache after write lock is released"
        );

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn ripple_path_find_rejects_too_busy_when_pathfind_gate_saturated() {
        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        // Drain all 16 PathFindGate permits.
        let mut permits = Vec::new();
        while let Ok(p) = crate::rpc::pathfind::acquire_pathfind_permit() {
            permits.push(p);
        }
        assert!(!permits.is_empty());

        for params in [
            serde_json::json!({"ledger_index": "validated"}),
            serde_json::json!({"ledger_index": 999_999}),
        ] {
            let (tx, rx) = tokio::sync::oneshot::channel();
            rt.handle_command(NodeCommand::RipplePathFind { params, reply: tx })
                .await;
            let err = rx
                .await
                .unwrap()
                .expect_err("saturated PathFindGate must reject before state resolution");
            assert_eq!(err.error, "tooBusy");
        }

        // Releasing one permit lets the command proceed past the gate (to parameter validation).
        permits.pop();
        let (tx, rx) = tokio::sync::oneshot::channel();
        rt.handle_command(NodeCommand::RipplePathFind {
            params: serde_json::json!({"ledger_index": "validated"}),
            reply: tx,
        })
        .await;
        let err = rx.await.unwrap().unwrap_err();
        assert_ne!(
            err.error, "tooBusy",
            "releasing a permit must allow ripple_path_find past PathFindGate"
        );

        drop(permits);
        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn cached_open_view_snapshot_throttles_epoch_bumps_and_refreshes_on_seq_or_window() {
        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let t0 = Instant::now();
        let snap0 = rt.cached_open_view_snapshot_at(t0);

        // Rapid same-ledger mutations & open_view_epoch bumps within the throttle window
        // must reuse the cached Arc<OpenView> instead of cloning per tx on the consensus loop.
        for i in 0u32..16 {
            let mut key = [0u8; 32];
            key[..4].copy_from_slice(&i.to_be_bytes());
            rt.open_view
                .raw_tx_insert(Hash256(key), &[0x11, 0x22], None)
                .unwrap();
            rt.bump_open_view_epoch();
            let snap_throttled = rt.cached_open_view_snapshot_at(t0 + Duration::from_millis(10));
            assert!(
                Arc::ptr_eq(&snap0, &snap_throttled),
                "rapid open_view_epoch bumps within throttle window must reuse cached Arc"
            );
        }

        // Once the throttle window elapses, the next snapshot refreshes and exposes new txs.
        let t1 = t0 + crate::rpc::handlers::OPEN_VIEW_SNAPSHOT_THROTTLE + Duration::from_millis(1);
        let snap1 = rt.cached_open_view_snapshot_at(t1);
        assert!(
            !Arc::ptr_eq(&snap0, &snap1),
            "snapshot must refresh after OPEN_VIEW_SNAPSHOT_THROTTLE elapses"
        );
        assert_eq!(snap1.tx_count(), 16);

        // Ledger sequence change must immediately refresh even at the exact same timestamp `t1`.
        rt.open_view.header_mut().ledger_seq += 1;
        rt.bump_open_view_epoch();
        let snap2 = rt.cached_open_view_snapshot_at(t1);
        assert!(
            !Arc::ptr_eq(&snap1, &snap2),
            "ledger sequence change must immediately bypass throttle and refresh"
        );
        assert_eq!(snap2.header().ledger_seq, snap1.header().ledger_seq + 1);

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn tx_queue_preflight_rejects_underpriced_replacement_before_engine_probe() {
        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let dst = Seed::from_passphrase("dst-preflight-elig")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        let tx_cfg = crate::config::TransactionQueueConfig {
            minimum_txn_in_ledger: 1,
            minimum_txn_in_ledger_standalone: 1,
            maximum_txn_per_account: 1,
            ..crate::config::TransactionQueueConfig::default()
        };
        rt.tx_queue = TxQueue::with_config_and_mode(true, &tx_cfg, false);

        // Apply 2 txs so open_view.tx_count() > target (1) and fee escalation activates.
        for seq in 1..=2u32 {
            let (id, raw) = make_signed_payment("masterpassphrase", dst, 10_000_000, seq);
            let obj = xrpl_codec::deserialize(&raw).unwrap();
            let res = rt
                .admit_transaction(id, &raw, &obj, ApplyFlags::NONE)
                .unwrap();
            assert!(res.applied);
        }

        // Enqueue seq 3 under fee escalation.
        let (id3, raw3) = make_signed_payment("masterpassphrase", dst, 10_000_000, 3);
        let obj3 = xrpl_codec::deserialize(&raw3).unwrap();
        assert_eq!(
            rt.admit_transaction(id3, &raw3, &obj3, ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TerQueued
        );

        // 1. An underpriced replacement for seq 3 with a FORGED signature must NOT skip
        //    signature verification: it must return `TemBadSignature` (so `record_peer_bad_tx`
        //    strikes the peer) rather than `TelCanNotQueueFee`.
        let dst2 = Seed::from_passphrase("dst-preflight-elig-2")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();
        let (_orig_id, orig_raw) = make_signed_payment("masterpassphrase", dst2, 10_000_000, 3);
        let mut bad_sig_obj = xrpl_codec::deserialize(&orig_raw).unwrap();
        let _ = bad_sig_obj.set_vl(xrpl_codec::sf::TXN_SIGNATURE, vec![0xDE; 64]);
        let bad_sig_raw = xrpl_codec::serialize(&bad_sig_obj).unwrap();
        let bad_sig_id = xrpl_codec::transaction_id(&bad_sig_obj).unwrap();

        let res = rt
            .admit_transaction(bad_sig_id, &bad_sig_raw, &bad_sig_obj, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(
            res.ter,
            TER::TemBadSignature,
            "forged-signature underpriced replacement must return TemBadSignature for peer strike"
        );
        assert!(
            !rt.ledger_mgr
                .is_sig_verified(&bad_sig_id, rt.open_view.rules()),
            "forged signature must not be cached as verified"
        );

        // 2. A VALIDLY SIGNED underpriced replacement whose payment semantics would fail
        //    `engine.probe()` (self-payment -> `TemRedundant`) must STILL short-circuit
        //    with `TelCanNotQueueFee` without running `engine.probe()`, and cache its verified sig.
        let master_acct = Seed::from_passphrase("masterpassphrase")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();
        let (valid_rep_id, valid_rep_raw) =
            make_signed_payment("masterpassphrase", master_acct, 10_000_000, 3);
        let valid_rep_obj = xrpl_codec::deserialize(&valid_rep_raw).unwrap();
        let valid_rep_res = rt
            .admit_transaction(
                valid_rep_id,
                &valid_rep_raw,
                &valid_rep_obj,
                ApplyFlags::NONE,
            )
            .unwrap();
        assert_eq!(
            valid_rep_res.ter,
            TER::TelCanNotQueueFee,
            "validly signed underpriced replacement must return TelCanNotQueueFee without running engine.probe()"
        );
        assert!(
            rt.ledger_mgr
                .is_sig_verified(&valid_rep_id, rt.open_view.rules()),
            "validly signed preflight-rejected tx must record verified sig in cache"
        );

        // 3. Per-account cap excess (seq 4 when max_per_account == 1): forged sig returns
        //    `TemBadSignature`, while a validly signed self-payment returns `TelCanNotQueueFull`
        //    without running `engine.probe()`.
        let (_orig_id4, orig_raw4) = make_signed_payment("masterpassphrase", dst2, 10_000_000, 4);
        let mut bad_sig_obj4 = xrpl_codec::deserialize(&orig_raw4).unwrap();
        let _ = bad_sig_obj4.set_vl(xrpl_codec::sf::TXN_SIGNATURE, vec![0xAD; 64]);
        let bad_sig_raw4 = xrpl_codec::serialize(&bad_sig_obj4).unwrap();
        let bad_sig_id4 = xrpl_codec::transaction_id(&bad_sig_obj4).unwrap();

        let res4 = rt
            .admit_transaction(bad_sig_id4, &bad_sig_raw4, &bad_sig_obj4, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(
            res4.ter,
            TER::TemBadSignature,
            "forged-signature per-account cap excess must return TemBadSignature"
        );

        let (valid_cap_id, valid_cap_raw) =
            make_signed_payment("masterpassphrase", master_acct, 10_000_000, 4);
        let valid_cap_obj = xrpl_codec::deserialize(&valid_cap_raw).unwrap();
        let valid_cap_res = rt
            .admit_transaction(
                valid_cap_id,
                &valid_cap_raw,
                &valid_cap_obj,
                ApplyFlags::NONE,
            )
            .unwrap();
        assert_eq!(
            valid_cap_res.ter,
            TER::TelCanNotQueueFull,
            "validly signed per-account cap excess must return TelCanNotQueueFull without running engine.probe()"
        );

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }

    #[tokio::test]
    async fn tm_transactions_verified_slice_yields_on_elapsed_budget_and_requeues_remainder() {
        let mut rt = build_test_runtime(true).await;
        let db_dir = rt.cfg.resolved_node_db_path.clone();

        let dst = Seed::from_passphrase("dst-slice-budget")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        let mut verified = Vec::new();
        for seq in 1..=5u32 {
            let (id, raw) = make_signed_payment("masterpassphrase", dst, 10_000_000, seq);
            let mut obj = xrpl_codec::deserialize(&raw).unwrap();
            // Corrupt TXN_SIGNATURE on seqs 2..=5 while keeping `ApplyFlags::PREVERIFIED_SIG`
            // so draining proves signatures are NOT re-verified across requeue yields.
            if seq >= 2 {
                let _ = obj.set_vl(xrpl_codec::sf::TXN_SIGNATURE, vec![0xEE; 64]);
            }
            let tx_msg = TMTransaction {
                raw_transaction: raw,
                status: TransactionStatus::TsCurrent,
                receive_timestamp: None,
                deferred: Some(false),
            };
            verified.push((id, tx_msg, obj, ApplyFlags::PREVERIFIED_SIG));
        }

        let peer_id = PeerId(42);
        let expected_fp = Some(rt.open_view.rules().fingerprint());

        // With a zero elapsed-time budget, the loop admits 1 tx for forward progress,
        // then yields and pushes the remaining 4 already-verified txs onto `verified_tx_requeue`
        // (NOT back onto raw `bulk_overlay_queue`).
        let admitted = rt
            .admit_verified_tx_slice_with_budget(peer_id, verified, Duration::ZERO)
            .await;
        assert_eq!(
            admitted, 1,
            "slice budget must admit at least 1 tx then yield"
        );
        assert_eq!(
            rt.bulk_overlay_queue.len(),
            0,
            "already-verified remainder must not be pushed back onto raw bulk_overlay_queue"
        );
        assert_eq!(
            rt.verified_tx_requeue.len(),
            4,
            "remaining 4 verified txs must be queued in verified_tx_requeue"
        );
        assert!(rt.verified_tx_requeue_bytes > 0);
        assert!(
            rt.verified_tx_requeue
                .iter()
                .all(|item| item.peer_id == peer_id && item.rules_fingerprint == expected_fp),
            "requeued items must preserve peer_id and pre-verified rules fingerprint"
        );

        // Draining with a zero budget admits 1 more tx for forward progress without re-verifying sigs.
        let drained_one = rt
            .drain_verified_tx_requeue_with_budget(Duration::ZERO)
            .await;
        assert_eq!(drained_one, 1);
        assert_eq!(rt.verified_tx_requeue.len(), 3);
        assert_eq!(
            rt.deferred_txs.len(),
            2,
            "seq 2 with corrupted sig must succeed via PREVERIFIED_SIG without re-verification"
        );

        // Draining with full budget completes the remaining 3 without re-verifying signatures.
        let drained_rest = rt
            .drain_verified_tx_requeue_with_budget(Duration::from_secs(5))
            .await;
        assert_eq!(drained_rest, 3);
        assert!(rt.verified_tx_requeue.is_empty());
        assert_eq!(rt.verified_tx_requeue_bytes, 0);
        assert_eq!(
            rt.deferred_txs.len(),
            5,
            "all 5 txs must be admitted cleanly across slice yields without re-verifying signatures"
        );

        rt.overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(db_dir);
    }
}
