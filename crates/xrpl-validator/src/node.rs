//! `ValidatorNode` async Tokio coordinator wiring overlay, RCPA consensus,
//! transaction pool/relay, `LedgerManager`, `SyncEngine`, and RPC commands.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use xrpl_codec::{deserialize, sf, stobject_to_json, transaction_id, K_MAX_NATIVE_N};
use xrpl_consensus::{
    AvalancheState, ConsensusAction, ConsensusConfig, ConsensusEngine, ConsensusMode,
    ConsensusParms, ConsensusPhase, PeerProposal, Proposal, SeqProxy, SignedValidation, TxSet,
};
use xrpl_crypto::{sha512_half, AccountId, Hash256, NodePublicKey};
use xrpl_nodestore::LedgerSnapshot;
use xrpl_overlay::handshake::RIPPLE_EPOCH_UNIX_OFFSET;
use xrpl_overlay::messages::{
    NodeEvent, NodeStatus, PeerMessage, TMEndpointV2, TMEndpoints, TMManifest, TMManifests,
    TMProposeSet, TMStatusChange, TMTransaction, TMValidation, TransactionStatus,
};
use xrpl_overlay::{
    OverlayConfig, OverlayEvent, OverlayHandle, OverlayManager, PeerDirection, PeerId, PeerState,
    TrackingState,
};
use xrpl_shamap::{LedgerHeader, SHAMapKind};
use xrpl_tx_engine::flags::{
    LSF_DEFAULT_RIPPLE, LSF_DEPOSIT_AUTH, LSF_DISABLE_MASTER, LSF_DISALLOW_XRP, LSF_GLOBAL_FREEZE,
    LSF_NO_FREEZE, LSF_PASSWORD_SPENT, LSF_REQUIRE_AUTH, LSF_REQUIRE_DEST_TAG,
};
use xrpl_tx_engine::{
    is_pseudo_tx, AmendmentRegistry, ApplyFlags, ApplyResult, Keylet, OpenView, ReadView,
    TransactionEngine, TxEngineError, TER,
};

use crate::config::ValidatorConfig;
use crate::error::{RpcError, ValidatorError};
use crate::ledger_store::{LedgerManager, PersistedLedger, PreparedLedgerStore, StoreJobKind};
use crate::rpc::{spawn_rpc_server, RpcRuntimeMetrics};
use crate::sync::{
    serve_get_ledger_from_store, CompletedSync, FetchEvent, GetLedgerReply, SyncEngine,
};
use crate::telemetry::{
    message_type_wire_name, read_process_memory_bytes, render_prometheus_metrics,
    AcquiringLedgerEntry, AmendmentItem, AmendmentsSummary, AmendmentsTelemetry,
    AvalancheStageThreshold, AvalancheThresholds, ConsensusTelemetry, DisputeEntry, FeeTelemetry,
    FlagLedgerCountdown, LedgerSummary, LedgerTelemetry, NodeTelemetry, OpenLedgerTelemetry,
    OverlayMessageCounters, OverlayTelemetry, PeerTelemetry, ProposalEntry, RuntimeTelemetry,
    TelemetrySnapshot, TrustedValidatorEntry, ValidationEntry, CORE_OVERLAY_MESSAGE_TYPES,
};
use crate::tx_queue::TxQueue;
use crate::validator_list::{fetch_periodically, ValidatorList};
use std::sync::atomic::Ordering;

const CONSENSUS_TICK_MS: u64 = 50;
/// Canonical RCPA `timer_entry` granularity (`rippled::ConsensusParms::ledgerGRANULARITY = 1s`).
/// Sync/hedge retries still run on the 50ms event-loop tick while avalanche round counters
/// advance once per second so `av_min_rounds` (2s) and `av_stalled_rounds` (4s) match `rippled`.
const CONSENSUS_TIMER_GRANULARITY_MS: u64 = 1_000;
const STANDALONE_TX_BATCH_MS: u64 = 250;
const STANDALONE_IDLE_CLOSE_MS: u64 = 2_000;
const PEER_RECONNECT_INTERVAL_MS: u64 = 1_500;
const MAX_SEEN_CACHE: usize = 16_384;
/// Refresh interval for the lock-free `watch` telemetry cache served to `/api/telemetry` & `/metrics`.
const TELEMETRY_PUBLISH_INTERVAL_MS: u64 = 500;
/// Maximum concurrent in-flight read-only JSON-RPC requests admitted by the RPC runtime.
const MAX_INFLIGHT_RPC_READS: usize = 64;
/// Maximum concurrent in-flight write/admin JSON-RPC requests admitted by the RPC runtime.
const MAX_INFLIGHT_RPC_WRITES: usize = 32;
/// Maximum queued consensus-priority overlay events before shedding excess traffic.
const MAX_CONSENSUS_OVERLAY_QUEUE: usize = 2048;
/// Maximum consecutive consensus overlay events processed before returning to `tokio::select!`.
const MAX_CONSENSUS_OVERLAY_BURST: usize = 32;
/// Maximum queued non-consensus bulk overlay events before shedding excess gossip.
const MAX_BULK_OVERLAY_QUEUE: usize = 1024;
/// Maximum consecutive bulk overlay events processed before re-checking consensus ticks/messages.
const MAX_BULK_OVERLAY_BURST: usize = 8;
/// Maximum transactions admitted to the open/deferred transaction pool per round.
const MAX_OPEN_TXS: usize = 1024;
/// Maximum FIFO-buffered closed ledger persistence jobs when `store_tx` is temporarily full.
const MAX_PENDING_STORE_QUEUE: usize = 64;

/// Two-generation rotating dedup set that avoids sudden full-cache clears.
struct RotatingSet<T> {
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

    fn contains(&self, key: &T) -> bool {
        self.current.contains(key) || self.previous.contains(key)
    }

    fn insert(&mut self, key: T) -> bool {
        if self.contains(&key) {
            return false;
        }
        if self.current.len() >= self.max_gen {
            self.previous = std::mem::take(&mut self.current);
        }
        self.current.insert(key)
    }
}

/// Pre-serialized telemetry payload published off the validator loop onto a lock-free `watch`
/// channel so unlimited HTTP dashboard / Prometheus readers incur zero consensus-loop load.
#[derive(Debug)]
pub(crate) struct CachedTelemetry {
    pub json_bytes: Arc<Vec<u8>>,
    pub prometheus_bytes: Arc<Vec<u8>>,
}

struct InflightGuard {
    counter: Arc<RpcRuntimeMetrics>,
    is_write: bool,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if self.is_write {
            self.counter
                .rpc_inflight_writes
                .fetch_sub(1, Ordering::Relaxed);
        } else {
            self.counter
                .rpc_inflight_reads
                .fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Cohesive atomic publication of the validated tip, its immutable Bonneville snapshot,
/// pre-serialized tip responses, and the durable persisted tip.
///
/// Keeping validated sequence, hash, header, snapshot, and durable tip in one `Arc`
/// publication guarantees lock-free RPC readers never observe torn state across a ledger
/// boundary.
#[derive(Clone)]
pub(crate) struct PublishedTip {
    pub validated_seq: u32,
    pub validated_hash: Hash256,
    pub lcl_seq: u32,
    pub lcl_hash: Hash256,
    pub validated_header: Option<Arc<LedgerHeader>>,
    pub validated_snapshot: Option<Arc<xrpl_bonneville::StateSnapshot>>,
    pub durable_seq: u32,
    pub durable_hash: Hash256,
    pub ledger_closed_envelope: Arc<[u8]>,
    pub ledger_header_envelope: Option<Arc<[u8]>>,
    pub header_raw_hex: Option<Arc<str>>,
    pub header_meta_json: Option<Arc<str>>,
    pub tx_store: Arc<dyn xrpl_nodestore::NodeStore>,
    pub recent_validated: Arc<[(u32, Hash256)]>,
}

impl std::fmt::Debug for PublishedTip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublishedTip")
            .field("validated_seq", &self.validated_seq)
            .field("validated_hash", &self.validated_hash)
            .field("durable_seq", &self.durable_seq)
            .finish_non_exhaustive()
    }
}

fn build_published_tip(ledger_mgr: &LedgerManager) -> Arc<PublishedTip> {
    let (validated_seq, validated_hash) = ledger_mgr.validated();
    let (lcl_seq, lcl_hash) = ledger_mgr.lcl();
    let (durable_seq, durable_hash) = ledger_mgr.durable_validated();
    let (validated_header, validated_snapshot) = match ledger_mgr.validated_state_snapshot() {
        Some((hdr, snap)) => (Some(Arc::new(hdr)), Some(snap)),
        None => (ledger_mgr.get_header(&validated_hash).map(Arc::new), None),
    };
    let ledger_closed_envelope: Arc<[u8]> = format!(
        "{{\"result\":{{\"ledger_hash\":\"{validated_hash}\",\"ledger_index\":{validated_seq},\"status\":\"success\"}}}}"
    )
    .into_bytes()
    .into();
    let (ledger_header_envelope, header_raw_hex, header_meta_json) =
        if let Some(hdr) = validated_header.as_deref() {
            let hdr_env = crate::history_rpc::try_ledger_header_from_tip(hdr, true, &Value::Null)
                .and_then(Result::ok)
                .and_then(|res| serde_json::to_vec(&json!({ "result": res })).ok())
                .map(Arc::<[u8]>::from);
            let raw_hex: Arc<str> = Arc::from(hex::encode_upper(hdr.encode_raw(false)));
            let meta_json: Arc<str> = Arc::from(format!(
            ",\"ledger_hash\":\"{}\",\"ledger_index\":{},\"status\":\"success\",\"validated\":true",
            hex::encode_upper(hdr.hash),
            hdr.ledger_seq
        ));
            (hdr_env, Some(raw_hex), Some(meta_json))
        } else {
            (None, None, None)
        };
    let recent_validated: Arc<[(u32, Hash256)]> = ledger_mgr
        .recent_validated_window(512)
        .into_boxed_slice()
        .into();
    Arc::new(PublishedTip {
        validated_seq,
        validated_hash,
        lcl_seq,
        lcl_hash,
        validated_header,
        validated_snapshot,
        durable_seq,
        durable_hash,
        ledger_closed_envelope,
        ledger_header_envelope,
        header_raw_hex,
        header_meta_json,
        tx_store: ledger_mgr.tx_store(),
        recent_validated,
    })
}

fn targets_published_validated_tip(params: &Value, tip: &PublishedTip) -> bool {
    if let Some(hash_val) = params.get("ledger_hash") {
        return hash_val
            .as_str()
            .and_then(|s| s.parse::<Hash256>().ok())
            .is_some_and(|h| h == tip.validated_hash);
    }
    match params.get("ledger_index") {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => {
            s == "validated"
                || (s == "closed"
                    && tip.lcl_seq == tip.validated_seq
                    && tip.lcl_hash == tip.validated_hash)
        }
        Some(Value::Number(n)) => n.as_u64() == Some(u64::from(tip.validated_seq)),
        Some(_) => false,
    }
}

/// Cloneable handle for querying and controlling a running [`ValidatorNode`].
#[derive(Debug, Clone)]
pub struct ValidatorHandle {
    cmd_tx: mpsc::Sender<QueuedCommand>,
    shutdown_tx: watch::Sender<bool>,
    telemetry_rx: watch::Receiver<Option<Arc<CachedTelemetry>>>,
    validated_tip_rx: watch::Receiver<Arc<PublishedTip>>,
    rpc_metrics: Arc<RpcRuntimeMetrics>,
    rpc_read_sem: Arc<Semaphore>,
    rpc_write_sem: Arc<Semaphore>,
    account_json_cache: Arc<crate::history_rpc::AccountJsonCache>,
    recent_tx_cache: Arc<crate::history_rpc::RecentTxCache>,
    local_peer_addr: SocketAddr,
    rpc_addr: Option<SocketAddr>,
    node_public_key: NodePublicKey,
    validator_public_key: Option<NodePublicKey>,
}

impl ValidatorHandle {
    /// Returns the bound P2P overlay TCP socket address.
    #[must_use]
    pub const fn peer_addr(&self) -> SocketAddr {
        self.local_peer_addr
    }

    /// Returns the bound HTTP JSON-RPC socket address, if enabled.
    #[must_use]
    pub const fn rpc_addr(&self) -> Option<SocketAddr> {
        self.rpc_addr
    }

    /// Returns the local node's `n9...` public key.
    #[must_use]
    pub const fn node_public_key(&self) -> NodePublicKey {
        self.node_public_key
    }

    /// Returns the configured validator public key, if validating.
    #[must_use]
    pub const fn validator_public_key(&self) -> Option<NodePublicKey> {
        self.validator_public_key
    }

    /// Zero-DOM fast path writing the complete `{"result":{...}}` JSON envelope directly
    /// into `out` for hot in-memory/cached read-only RPCs. Returns `None` when the method
    /// or cold-disk cache miss should be handled by [`ValidatorHandle::call_rpc`].
    pub(crate) fn call_rpc_raw(
        &self,
        method: &str,
        params: &Value,
        out: &mut Vec<u8>,
    ) -> Option<Result<(), RpcError>> {
        match method {
            "ping" => {
                self.rpc_metrics
                    .rpc_requests_total
                    .fetch_add(1, Ordering::Relaxed);
                out.clear();
                out.extend_from_slice(br#"{"result":{"status":"success"}}"#);
                Some(Ok(()))
            }
            "ledger_closed" => {
                self.rpc_metrics
                    .rpc_requests_total
                    .fetch_add(1, Ordering::Relaxed);
                if self.cmd_tx.is_closed() {
                    return Some(Err(RpcError::bad_syntax("validator node has shut down")));
                }
                let tip = self.validated_tip_rx.borrow();
                out.clear();
                out.extend_from_slice(&tip.ledger_closed_envelope);
                Some(Ok(()))
            }
            "ledger" => {
                let want_extra = params
                    .get("transactions")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || params
                        .get("expand")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    || params
                        .get("accounts")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    || params.get("full").and_then(Value::as_bool).unwrap_or(false);
                if want_extra || self.cmd_tx.is_closed() {
                    return None;
                }
                let tip = self.validated_tip_rx.borrow();
                if targets_published_validated_tip(params, &tip) {
                    if let Some(env) = tip.ledger_header_envelope.as_deref() {
                        self.rpc_metrics
                            .rpc_requests_total
                            .fetch_add(1, Ordering::Relaxed);
                        out.clear();
                        out.extend_from_slice(env);
                        return Some(Ok(()));
                    }
                }
                None
            }
            "account_info" | "ledger_data" | "book_offers" => {
                if self.cmd_tx.is_closed() {
                    return None;
                }
                let tip = self.validated_tip_rx.borrow().clone();
                if !targets_published_validated_tip(params, &tip) {
                    return None;
                }
                let (Some(snap), Some(meta_json)) = (
                    tip.validated_snapshot.as_deref(),
                    tip.header_meta_json.as_deref(),
                ) else {
                    return None;
                };
                let res = match method {
                    "account_info" => crate::history_rpc::try_account_info_raw_cached(
                        meta_json,
                        snap,
                        &self.account_json_cache,
                        params,
                        out,
                    ),
                    "ledger_data" => {
                        let raw_hex = tip.header_raw_hex.as_deref()?;
                        crate::history_rpc::try_ledger_data_raw_cached(
                            raw_hex, meta_json, snap, params, out,
                        )
                    }
                    "book_offers" => {
                        crate::history_rpc::try_book_offers_raw_cached(meta_json, snap, params, out)
                    }
                    _ => None,
                }?;
                self.rpc_metrics
                    .rpc_requests_total
                    .fetch_add(1, Ordering::Relaxed);
                Some(res)
            }
            _ => None,
        }
    }

    /// Executes a JSON-RPC method against the running node.
    pub async fn call_rpc(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        self.rpc_metrics
            .rpc_requests_total
            .fetch_add(1, Ordering::Relaxed);
        if method == "ping" {
            return Ok(json!({ "status": "success" }));
        }
        if method == "ledger_closed" {
            if self.cmd_tx.is_closed() {
                return Err(RpcError::bad_syntax("validator node has shut down"));
            }
            let tip = self.validated_tip_rx.borrow().clone();
            return Ok(json!({
                "status": "success",
                "ledger_hash": tip.validated_hash.to_string(),
                "ledger_index": tip.validated_seq,
            }));
        }
        let is_write = matches!(method, "submit" | "feature");
        let sem = if is_write {
            &self.rpc_write_sem
        } else {
            &self.rpc_read_sem
        };
        let Ok(_permit) = sem.try_acquire() else {
            self.rpc_metrics
                .rpc_requests_rejected_overload_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(RpcError::too_busy(
                "RPC concurrency limit reached; try again shortly.",
            ));
        };
        if is_write {
            self.rpc_metrics
                .rpc_inflight_writes
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.rpc_metrics
                .rpc_inflight_reads
                .fetch_add(1, Ordering::Relaxed);
        }
        let _inflight_guard = InflightGuard {
            counter: Arc::clone(&self.rpc_metrics),
            is_write,
        };

        // Off-loop `tx` lookup directly against `RecentTxCache` (inline hit) and
        // `TxLedgerStore` (lock-free positional `pread` on bounded read pool).
        if method == "tx" {
            if self.cmd_tx.is_closed() {
                return Err(RpcError::bad_syntax("validator node has shut down"));
            }
            if let Some(res) =
                crate::history_rpc::try_tx_lookup_cached(&self.recent_tx_cache, &params)
            {
                return res;
            }
            let tip = self.validated_tip_rx.borrow().clone();
            if !tip.recent_validated.is_empty() {
                let store = Arc::clone(&tip.tx_store);
                let recent = Arc::clone(&tip.recent_validated);
                let tx_cache = Arc::clone(&self.recent_tx_cache);
                let params_owned = params;
                return tokio::task::spawn_blocking(move || {
                    crate::history_rpc::tx_lookup_from_store(
                        store.as_ref(),
                        &recent,
                        tx_cache.as_ref(),
                        &params_owned,
                    )
                })
                .await
                .map_err(|_| RpcError::bad_syntax("RPC read worker panicked"))?;
            }
        }

        // Lock-free `ledger` fast path (header-only inline, or `transactions: true` via
        // `RecentTxCache` inline hit / `TxLedgerStore` off-loop without ever hydrating the
        // 20M-object state SHAMap).
        if method == "ledger" {
            if self.cmd_tx.is_closed() {
                return Err(RpcError::bad_syntax("validator node has shut down"));
            }
            let tip = self.validated_tip_rx.borrow().clone();
            if targets_published_validated_tip(&params, &tip) {
                if let Some(header) = tip.validated_header.as_deref() {
                    if let Some(res) =
                        crate::history_rpc::try_ledger_header_from_tip(header, true, &params)
                    {
                        return res;
                    }
                }
            }
            let full = params.get("full").and_then(Value::as_bool).unwrap_or(false);
            let accounts = params
                .get("accounts")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !full && !accounts {
                let target_hash = if targets_published_validated_tip(&params, &tip) {
                    Some(tip.validated_hash)
                } else if let Some(h_str) = params.get("ledger_hash").and_then(Value::as_str) {
                    h_str
                        .parse::<Hash256>()
                        .ok()
                        .filter(|h| tip.recent_validated.iter().any(|(_, rh)| rh == h))
                } else if let Some(seq) = params
                    .get("ledger_index")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                {
                    tip.recent_validated
                        .iter()
                        .find(|(s, _)| *s == seq)
                        .map(|(_, h)| *h)
                } else {
                    None
                };
                if let Some(ledger_hash) = target_hash {
                    if let Some(res) = crate::history_rpc::try_ledger_with_txs_cached(
                        &self.recent_tx_cache,
                        &ledger_hash,
                        true,
                        &params,
                    ) {
                        return res;
                    }
                    let store = Arc::clone(&tip.tx_store);
                    let tx_cache = Arc::clone(&self.recent_tx_cache);
                    let params_owned = params.clone();
                    if let Some(val) = tokio::task::spawn_blocking(move || {
                        crate::history_rpc::ledger_with_txs_from_store(
                            store.as_ref(),
                            ledger_hash,
                            tx_cache.as_ref(),
                            true,
                            &params_owned,
                        )
                    })
                    .await
                    .map_err(|_| RpcError::bad_syntax("RPC read worker panicked"))??
                    {
                        return Ok(val);
                    }
                }
            }
        }

        // Lock-free Bonneville snapshot read path for read-only methods targeting the
        // published validated tip (zero Mutex<FlatState>, zero consensus event loop hop).
        // Pure-RAM RecordCache hits run inline with zero `spawn_blocking` thread hop;
        // cold-disk misses automatically fall back to `spawn_blocking` so async workers
        // never block on disk I/O.
        if matches!(
            method,
            "account_info"
                | "ledger_data"
                | "book_offers"
                | "ledger_entry"
                | "account_objects"
                | "account_lines"
        ) {
            if self.cmd_tx.is_closed() {
                return Err(RpcError::bad_syntax("validator node has shut down"));
            }
            let tip = self.validated_tip_rx.borrow().clone();
            if targets_published_validated_tip(&params, &tip) {
                if let (Some(header), Some(snap)) =
                    (tip.validated_header.clone(), tip.validated_snapshot.clone())
                {
                    let inline_hit = match method {
                        "account_info" => crate::history_rpc::try_account_info_cached(
                            &header, &snap, true, &params,
                        ),
                        "ledger_data" => crate::history_rpc::try_ledger_data_cached(
                            &header, &snap, true, &params,
                        ),
                        "book_offers" => crate::history_rpc::try_book_offers_cached(
                            &header, &snap, true, &params,
                        ),
                        "ledger_entry" => crate::history_rpc::try_ledger_entry_cached(
                            &header, &snap, true, &params,
                        ),
                        _ => None,
                    };
                    if let Some(res) = inline_hit {
                        return res;
                    }
                    let method_owned = method.to_owned();
                    let params_owned = params;
                    return tokio::task::spawn_blocking(move || match method_owned.as_str() {
                        "account_info" => crate::history_rpc::account_info_from_snapshot(
                            &header,
                            &snap,
                            true,
                            &params_owned,
                        ),
                        "ledger_data" => crate::history_rpc::ledger_data_from_snapshot(
                            &header,
                            &snap,
                            true,
                            &params_owned,
                        ),
                        "book_offers" => crate::history_rpc::book_offers_from_snapshot(
                            &header,
                            &snap,
                            true,
                            &params_owned,
                        ),
                        "ledger_entry" => crate::history_rpc::ledger_entry_from_snapshot(
                            &header,
                            &snap,
                            true,
                            &params_owned,
                        ),
                        "account_objects" => crate::history_rpc::account_objects_from_snapshot(
                            &header,
                            &snap,
                            true,
                            &params_owned,
                        ),
                        "account_lines" => crate::history_rpc::account_lines_from_snapshot(
                            &header,
                            &snap,
                            true,
                            &params_owned,
                        ),
                        _ => unreachable!(),
                    })
                    .await
                    .map_err(|_| RpcError::bad_syntax("RPC read worker panicked"))?;
                }
            }
        }
        let (tx, rx) = oneshot::channel();
        let cmd = match method {
            "server_info" => NodeCommand::ServerInfo(tx),
            "server_state" => NodeCommand::ServerState(tx),
            "consensus_info" => NodeCommand::ConsensusInfo(tx),
            "fee" => NodeCommand::Fee(tx),
            "ledger" => NodeCommand::Ledger { params, reply: tx },
            "ledger_current" => NodeCommand::LedgerCurrent(tx),
            "ledger_data" => NodeCommand::LedgerData { params, reply: tx },
            "ledger_entry" => NodeCommand::LedgerEntry { params, reply: tx },
            "tx" => NodeCommand::Tx { params, reply: tx },
            "account_tx" => NodeCommand::AccountTx { params, reply: tx },
            "account_info" => NodeCommand::AccountInfo { params, reply: tx },
            "account_objects" => NodeCommand::AccountObjects { params, reply: tx },
            "account_lines" => NodeCommand::AccountLines { params, reply: tx },
            "book_offers" => NodeCommand::BookOffers { params, reply: tx },
            "submit" => NodeCommand::Submit { params, reply: tx },
            "feature" => NodeCommand::Feature { params, reply: tx },
            _ => {
                return Err(RpcError::unknown_cmd(format!("Unknown method `{method}`.")));
            }
        };
        match self.cmd_tx.try_send(QueuedCommand {
            enqueued_at: Instant::now(),
            cmd,
        }) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.rpc_metrics
                    .rpc_requests_rejected_overload_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(RpcError::too_busy(
                    "Node command queue is saturated; try again shortly.",
                ));
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Err(RpcError::bad_syntax("validator node has shut down"));
            }
        }
        rx.await
            .map_err(|_| RpcError::bad_syntax("validator node dropped RPC reply"))?
    }

    /// Fetches a comprehensive ground-level runtime telemetry snapshot.
    pub async fn telemetry(&self) -> Result<TelemetrySnapshot, RpcError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(QueuedCommand {
                enqueued_at: Instant::now(),
                cmd: NodeCommand::Telemetry(tx),
            })
            .await
            .map_err(|_| RpcError::bad_syntax("validator node has shut down"))?;
        rx.await
            .map_err(|_| RpcError::bad_syntax("validator node dropped telemetry reply"))
    }

    /// Returns the shared HTTP/RPC runtime metrics handle.
    #[must_use]
    pub(crate) fn rpc_metrics(&self) -> Arc<RpcRuntimeMetrics> {
        Arc::clone(&self.rpc_metrics)
    }

    /// Returns the latest pre-serialized telemetry snapshot without touching the validator loop.
    #[must_use]
    pub(crate) fn cached_telemetry(&self) -> Option<Arc<CachedTelemetry>> {
        self.telemetry_rx.borrow().clone()
    }

    /// Subscribes to real-time pre-serialized telemetry updates (for SSE `/api/events`).
    #[must_use]
    pub(crate) fn subscribe_telemetry(
        &self,
    ) -> tokio::sync::watch::Receiver<Option<Arc<CachedTelemetry>>> {
        self.telemetry_rx.clone()
    }

    /// Dials an outbound peer address via the node's overlay manager.
    pub async fn connect_peer(&self, addr: SocketAddr) -> Result<PeerId, ValidatorError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(QueuedCommand {
                enqueued_at: Instant::now(),
                cmd: NodeCommand::ConnectPeer { addr, reply: tx },
            })
            .await
            .map_err(|_| ValidatorError::Startup("node shut down".to_owned()))?;
        rx.await
            .map_err(|_| ValidatorError::Startup("node dropped reply".to_owned()))?
    }

    /// Signals graceful shutdown to the validator node and RPC server.
    pub fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Running validator instance owning background tasks until [`RunningValidator::shutdown`] is awaited.
#[derive(Debug)]
pub struct RunningValidator {
    handle: ValidatorHandle,
    node_task: JoinHandle<Result<(), ValidatorError>>,
    connector_task: Option<JoinHandle<()>>,
    rpc_task: Option<JoinHandle<()>>,
}

impl RunningValidator {
    /// Returns a cloneable [`ValidatorHandle`].
    #[must_use]
    pub fn handle(&self) -> ValidatorHandle {
        self.handle.clone()
    }

    /// Gracefully stops the RPC server, peer connector, overlay, and `NodeStore`.
    pub async fn shutdown(self) -> Result<(), ValidatorError> {
        self.handle.trigger_shutdown();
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

struct QueuedCommand {
    enqueued_at: Instant,
    cmd: NodeCommand,
}

enum NodeCommand {
    ServerInfo(oneshot::Sender<Result<Value, RpcError>>),
    ServerState(oneshot::Sender<Result<Value, RpcError>>),
    ConsensusInfo(oneshot::Sender<Result<Value, RpcError>>),
    Fee(oneshot::Sender<Result<Value, RpcError>>),
    Telemetry(oneshot::Sender<TelemetrySnapshot>),
    Ledger {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    LedgerCurrent(oneshot::Sender<Result<Value, RpcError>>),
    LedgerData {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    LedgerEntry {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    Tx {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    AccountTx {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    AccountInfo {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    AccountObjects {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    AccountLines {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    BookOffers {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    Submit {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    Feature {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    ConnectPeer {
        addr: SocketAddr,
        reply: oneshot::Sender<Result<PeerId, ValidatorError>>,
    },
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
        overlay_cfg.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
        overlay_cfg.transport_mode = cfg.peer_transport;
        overlay_cfg.network_id = cfg.network_id;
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

        let parms = cfg
            .consensus_parms_override
            .clone()
            .unwrap_or_else(|| ConsensusParms {
                ledger_idle_interval_ms: cfg.idle_interval_ms,
                enforce_resolution_idle_floor: cfg.enforce_resolution_idle_floor,
                ..ConsensusParms::rippled_modern()
            });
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
        let mut engine = ConsensusEngine::new(consensus_cfg, initial_header, now_s, 0);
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

        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (telemetry_tx, telemetry_rx) = watch::channel(None);
        let (validated_tip_tx, validated_tip_rx) = watch::channel(build_published_tip(&ledger_mgr));
        let rpc_metrics = Arc::new(RpcRuntimeMetrics::default());

        let mut handle = ValidatorHandle {
            cmd_tx,
            shutdown_tx: shutdown_tx.clone(),
            telemetry_rx,
            validated_tip_rx,
            rpc_metrics: Arc::clone(&rpc_metrics),
            rpc_read_sem: Arc::new(Semaphore::new(MAX_INFLIGHT_RPC_READS)),
            rpc_write_sem: Arc::new(Semaphore::new(MAX_INFLIGHT_RPC_WRITES)),
            account_json_cache: Arc::new(crate::history_rpc::AccountJsonCache::default()),
            recent_tx_cache: Arc::new(crate::history_rpc::RecentTxCache::default()),
            local_peer_addr,
            rpc_addr: None,
            node_public_key: cfg.node_public_key,
            validator_public_key: validator_keys.map(|(pk, _)| pk),
        };

        let rpc_task = if let Some(rpc_bind) = cfg.rpc_addr {
            let (bound_rpc, task) = spawn_rpc_server(
                rpc_bind,
                &cfg.rpc_admin,
                handle.clone(),
                shutdown_rx.clone(),
            )
            .await?;
            handle.rpc_addr = Some(bound_rpc);
            Some(task)
        } else {
            None
        };

        let (discovery_tx, discovery_rx) = mpsc::channel(128);
        let connector_task = if !cfg.standalone {
            let mut targets = cfg.ips_fixed.clone();
            for addr in &cfg.ips {
                if !targets.contains(addr) {
                    targets.push(*addr);
                }
            }
            Some(tokio::spawn(run_peer_connector(
                overlay.clone(),
                targets,
                local_peer_addr,
                discovery_rx,
                shutdown_rx.clone(),
            )))
        } else {
            None
        };

        let validator_list = ValidatorList::new(cfg.validator_list.as_ref().map(|(_, key)| *key));
        let mut tx_queue = TxQueue::new(cfg.standalone);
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

        let state = NodeRuntime {
            tx_queue,
            cfg,
            validator_list,
            static_unl: trusted_unl,
            discovery_tx,
            bootstrap,
            proposing,
            boot_instant,
            ledger_mgr,
            engine,
            open_view,
            sync: SyncEngine::new(),
            store_tx: Some(store_tx),
            store_rx,
            store_thread: Some(store_thread),
            pending_store_queue: VecDeque::new(),
            pending_store_hashes: HashMap::new(),
            compact_tx,
            compact_rx,
            last_compaction_check: Instant::now(),
            compaction_in_flight: false,
            overlay,
            overlay_rx,
            consensus_overlay_queue: VecDeque::new(),
            bulk_overlay_queue: VecDeque::new(),
            get_ledger_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_GET_LEDGER_READS)),
            cmd_rx,
            shutdown_rx,
            telemetry_tx,
            validated_tip_tx,
            rpc_metrics,
            last_telemetry_publish: Instant::now() - Duration::from_secs(10),
            last_endpoints_gossip: Instant::now(),
            open_started: Instant::now(),
            establish_started: None,
            deferred_txs: BTreeMap::new(),
            held_txs: BTreeMap::new(),
            seen_txs: RotatingSet::new(MAX_SEEN_CACHE),
            seen_proposals: RotatingSet::new(MAX_SEEN_CACHE),
            seen_validations: RotatingSet::new(MAX_SEEN_CACHE),
            last_self_validation: None,
            overlay_rx_counts: seeded_overlay_counters(),
            overlay_tx_counts: seeded_overlay_counters(),
            event_loop_max_stall_ms: 0,
            event_loop_stalls: BTreeMap::new(),
            last_close_ledger_ms: 0,
            last_consensus_tick_ms: None,
            wrong_ledger_switches_total: 0,
        };

        let node_task = tokio::spawn(state.run());
        info!(
            peer_addr = %local_peer_addr,
            rpc_addr = ?handle.rpc_addr,
            pubkey = %handle.node_public_key,
            "xrpl-validator started"
        );

        Ok(RunningValidator {
            handle,
            node_task,
            connector_task,
            rpc_task,
        })
    }
}

struct NodeRuntime {
    cfg: ValidatorConfig,
    validator_list: ValidatorList,
    static_unl: Vec<NodePublicKey>,
    discovery_tx: mpsc::Sender<SocketAddr>,
    bootstrap: Option<Hash256>,
    proposing: bool,
    boot_instant: Instant,
    ledger_mgr: LedgerManager,
    engine: ConsensusEngine,
    open_view: OpenView,
    sync: SyncEngine,
    store_tx: Option<std::sync::mpsc::SyncSender<(Hash256, u32, PreparedLedgerStore)>>,
    store_rx: mpsc::Receiver<(
        StoreJobKind,
        Hash256,
        u32,
        Result<PersistedLedger, ValidatorError>,
    )>,
    store_thread: Option<std::thread::JoinHandle<()>>,
    pending_store_queue: VecDeque<(Hash256, u32, PreparedLedgerStore)>,
    pending_store_hashes: HashMap<Hash256, u32>,
    compact_tx: mpsc::Sender<Result<Option<xrpl_bonneville::CompactStats>, ValidatorError>>,
    compact_rx: mpsc::Receiver<Result<Option<xrpl_bonneville::CompactStats>, ValidatorError>>,
    last_compaction_check: Instant,
    compaction_in_flight: bool,
    overlay: OverlayHandle,
    overlay_rx: mpsc::Receiver<OverlayEvent>,
    consensus_overlay_queue: VecDeque<OverlayEvent>,
    bulk_overlay_queue: VecDeque<OverlayEvent>,
    get_ledger_semaphore: Arc<Semaphore>,
    cmd_rx: mpsc::Receiver<QueuedCommand>,
    shutdown_rx: watch::Receiver<bool>,
    telemetry_tx: watch::Sender<Option<Arc<CachedTelemetry>>>,
    validated_tip_tx: watch::Sender<Arc<PublishedTip>>,
    rpc_metrics: Arc<RpcRuntimeMetrics>,
    last_telemetry_publish: Instant,
    last_endpoints_gossip: Instant,
    open_started: Instant,
    establish_started: Option<Instant>,
    deferred_txs: BTreeMap<Hash256, (Vec<u8>, AccountId, SeqProxy)>,
    held_txs: BTreeMap<Hash256, (Vec<u8>, u8)>,
    tx_queue: TxQueue,
    seen_txs: RotatingSet<Hash256>,
    seen_proposals: RotatingSet<Hash256>,
    seen_validations: RotatingSet<Hash256>,
    last_self_validation: Option<SignedValidation>,
    overlay_rx_counts: BTreeMap<String, u64>,
    overlay_tx_counts: BTreeMap<String, u64>,
    event_loop_max_stall_ms: u64,
    event_loop_stalls: BTreeMap<String, u64>,
    last_close_ledger_ms: u64,
    last_consensus_tick_ms: Option<u64>,
    wrong_ledger_switches_total: u64,
}

/// Periodic `mtENDPOINTS` v2 self/peer gossip interval (matches `rippled` PeerFinder).
const ENDPOINTS_GOSSIP_INTERVAL_S: u64 = 60;
/// Periodic check interval for automatic background Bonneville segment compaction.
const BONNEVILLE_COMPACTION_CHECK_INTERVAL_S: u64 = 300;
/// Minimum aggregate dead bytes across sealed segments required before triggering a
/// background compaction pass (which also writes a full checkpoint).
const BONNEVILLE_COMPACTION_MIN_RECLAIM_BYTES: u64 = 64 * 1024 * 1024;
/// Max concurrent off-loop `TMGetLedger` historical disk reads so peer floods cannot
/// exhaust blocking threads or stall consensus.
const MAX_CONCURRENT_GET_LEDGER_READS: usize = 4;
/// Max inbound overlay events drained and classified per event-loop turn.
const OVERLAY_CLASSIFY_DRAIN_CAP: usize = 256;
/// Max transactions processed from a single `TMTransactions` batch before yielding back
/// to the event loop so consensus proposals/validations can preempt bulk tx floods.
const TX_BATCH_SLICE_CAP: usize = 16;
/// Max wall-clock time spent replaying `deferred_txs` / `held_txs` / `tx_queue` inside
/// `sync_open_view_to_engine` so a burst of pending transactions never stalls consensus.
const OPEN_VIEW_REPLAY_BUDGET_MS: u64 = 20;

fn is_consensus_priority_event(ev: &OverlayEvent) -> bool {
    match ev {
        OverlayEvent::PeerConnected(_) | OverlayEvent::PeerDisconnected { .. } => true,
        OverlayEvent::Message { message, .. } => matches!(
            message,
            PeerMessage::ProposeSet(_)
                | PeerMessage::Validation(_)
                | PeerMessage::HaveTransactionSet(_)
                | PeerMessage::StatusChange(_)
                | PeerMessage::Manifests(_)
        ),
    }
}

impl NodeRuntime {
    fn classify_overlay_event(&mut self, ev: OverlayEvent) {
        if is_consensus_priority_event(&ev) {
            if self.consensus_overlay_queue.len() < MAX_CONSENSUS_OVERLAY_QUEUE {
                self.consensus_overlay_queue.push_back(ev);
            } else {
                self.rpc_metrics
                    .overlay_bulk_dropped_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        } else if self.bulk_overlay_queue.len() < MAX_BULK_OVERLAY_QUEUE {
            self.bulk_overlay_queue.push_back(ev);
        } else {
            self.rpc_metrics
                .overlay_bulk_dropped_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn flush_store_queue(&mut self) {
        let Some(tx) = self.store_tx.as_ref() else {
            return;
        };
        while let Some(item) = self.pending_store_queue.pop_front() {
            match tx.try_send(item) {
                Ok(()) => {}
                Err(std::sync::mpsc::TrySendError::Full(item)) => {
                    self.pending_store_queue.push_front(item);
                    break;
                }
                Err(std::sync::mpsc::TrySendError::Disconnected((hash, seq, _))) => {
                    warn!(%hash, seq, "ledger-writer channel disconnected while flushing queue");
                    let _ = self.ledger_mgr.mark_closed_persisted(hash);
                    break;
                }
            }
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

    fn now_s(&self) -> u32 {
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
        if elapsed_ms >= 50 {
            *self
                .event_loop_stalls
                .entry(handler.to_owned())
                .or_insert(0) += 1;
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
        let tick_period = Duration::from_millis(CONSENSUS_TICK_MS);
        let mut next_tick = tokio::time::Instant::now();
        let mut consensus_burst: usize = 0;
        let mut bulk_burst: usize = 0;
        loop {
            if *self.shutdown_rx.borrow() {
                break;
            }
            let now = tokio::time::Instant::now();
            // 1. Consensus timer tick always runs first. Skip missed ticks.
            if now >= next_tick {
                next_tick = now + tick_period;
                consensus_burst = 0;
                bulk_burst = 0;
                let started = Instant::now();
                self.on_tick().await;
                self.record_handler_elapsed("tick", started);
            }
            // 2. Classify ready inbound overlay events so consensus messages preempt
            //    bulk traffic (transactions, GetLedger, LedgerData) and RPC commands,
            //    while capping burst work before returning to `tokio::select!`.
            self.drain_ready_overlay_events();
            if consensus_burst < MAX_CONSENSUS_OVERLAY_BURST {
                if let Some(ev) = self.consensus_overlay_queue.pop_front() {
                    consensus_burst += 1;
                    bulk_burst = 0;
                    let started = Instant::now();
                    self.handle_overlay_event(ev).await;
                    self.record_handler_elapsed("overlay_consensus", started);
                    continue;
                }
            }
            if bulk_burst < MAX_BULK_OVERLAY_BURST {
                if let Some(ev) = self.bulk_overlay_queue.pop_front() {
                    bulk_burst += 1;
                    let started = Instant::now();
                    self.handle_overlay_event(ev).await;
                    self.record_handler_elapsed("overlay_bulk", started);
                    continue;
                }
            }
            consensus_burst = 0;
            bulk_burst = 0;
            // 3. Wait for the next event in strict priority order (consensus/timer >
            //    overlay > off-loop store/fetch > validator list > RPC).
            tokio::select! {
                biased;
                changed = self.shutdown_rx.changed() => {
                    if changed.is_err() || *self.shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep_until(next_tick) => {}
                Some(ev) = self.overlay_rx.recv() => {
                    self.classify_overlay_event(ev);
                }
                Some(done) = self.store_rx.recv() => {
                    let started = Instant::now();
                    self.handle_stored_ledger(done).await;
                    self.record_handler_elapsed("store", started);
                }
                Some(compact_res) = self.compact_rx.recv() => {
                    self.compaction_in_flight = false;
                    let started = Instant::now();
                    match compact_res {
                        Ok(Some(stats)) => {
                            self.publish_validated_tip();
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
                Some(ev) = self.sync.next_fetch_event() => {
                    let started = Instant::now();
                    self.handle_fetch_event(ev).await;
                    self.record_handler_elapsed("fetch", started);
                }
                Some(body) = list_rx.recv() => {
                    if let Err(error) = self.validator_list.ingest(&body, self.now_s()) {
                        warn!(error, "validator-list response ignored");
                    }
                    self.refresh_validator_list();
                }
                Some(queued) = self.cmd_rx.recv() => {
                    let wait_us = u64::try_from(queued.enqueued_at.elapsed().as_micros())
                        .unwrap_or(u64::MAX);
                    self.rpc_metrics.record_queue_wait_us(wait_us);
                    let started = Instant::now();
                    self.handle_command(queued.cmd).await;
                    self.record_handler_elapsed("rpc", started);
                }
            }
        }

        if let Some(task) = list_task {
            task.abort();
            let _ = task.await;
        }
        // Drain and join the off-loop storage writer before syncing on shutdown.
        if let Some(tx) = self.store_tx.as_ref() {
            while let Some(item) = self.pending_store_queue.pop_front() {
                if tx.send(item).is_err() {
                    break;
                }
            }
        }
        self.store_tx = None;
        self.store_rx.close();
        if let Some(thread) = self.store_thread.take() {
            let _ = thread.join();
        }
        self.overlay.shutdown().await;
        self.ledger_mgr.sync_on_shutdown()?;
        Ok(())
    }

    fn refresh_validator_list(&mut self) {
        let keys = self.validator_list.keys(&self.static_unl, self.now_s());
        self.engine.set_validator_signers(&keys);
    }

    async fn publish_telemetry_cache(&mut self) {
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
        self.last_telemetry_publish = Instant::now();
    }

    async fn on_tick(&mut self) {
        self.flush_store_queue();
        if self.last_telemetry_publish.elapsed()
            >= Duration::from_millis(TELEMETRY_PUBLISH_INTERVAL_MS)
        {
            self.publish_telemetry_cache().await;
        }
        if !self.compaction_in_flight
            && self.last_compaction_check.elapsed()
                >= Duration::from_secs(BONNEVILLE_COMPACTION_CHECK_INTERVAL_S)
        {
            self.last_compaction_check = Instant::now();
            if let Some(flat_lock) = self.ledger_mgr.flat_state() {
                self.compaction_in_flight = true;
                let tx = self.compact_tx.clone();
                tokio::task::spawn_blocking(move || {
                    let res =
                        (|| -> Result<Option<xrpl_bonneville::CompactStats>, ValidatorError> {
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
                                        min_reclaim_bytes: BONNEVILLE_COMPACTION_MIN_RECLAIM_BYTES,
                                        include_active_segment: false,
                                    })
                                    .map_err(|e| ValidatorError::Database(e.to_string()))?
                            };
                            let Some(job) = job else {
                                return Ok(None);
                            };
                            let output = job
                                .execute()
                                .map_err(|e| ValidatorError::Database(e.to_string()))?;
                            let stats = {
                                let mut guard = flat_lock.lock().map_err(|_| {
                                    ValidatorError::Database(
                                        "bonneville flat state lock poisoned".into(),
                                    )
                                })?;
                                guard
                                    .commit_compaction(output)
                                    .map_err(|e| ValidatorError::Database(e.to_string()))?
                            };
                            Ok(Some(stats))
                        })();
                    let _ = tx.blocking_send(res);
                });
            }
        }
        if !self.cfg.standalone
            && self.last_endpoints_gossip.elapsed()
                >= Duration::from_secs(ENDPOINTS_GOSSIP_INTERVAL_S)
        {
            self.last_endpoints_gossip = Instant::now();
            self.gossip_endpoints().await;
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
        let consensus_due = self
            .last_consensus_tick_ms
            .is_none_or(|prev| now_ms.saturating_sub(prev) >= CONSENSUS_TIMER_GRANULARITY_MS);
        if consensus_due {
            self.last_consensus_tick_ms = Some(now_ms);
            self.refresh_flag_pseudo_txs();
            let actions = self.engine.timer_entry(now_s, now_ms);
            self.process_actions(actions).await;
        }
        self.sync
            .poll_retries(now_ms, &self.ledger_mgr, &self.overlay)
            .await;
    }

    fn publish_validated_tip(&self) {
        let next = build_published_tip(&self.ledger_mgr);
        self.validated_tip_tx.send_if_modified(|published| {
            let same = published.validated_seq == next.validated_seq
                && published.validated_hash == next.validated_hash
                && published.lcl_seq == next.lcl_seq
                && published.lcl_hash == next.lcl_hash
                && published.durable_seq == next.durable_seq
                && published.durable_hash == next.durable_hash
                && published.validated_snapshot.is_some() == next.validated_snapshot.is_some();
            if same {
                return false;
            }
            *published = next;
            true
        });
    }

    async fn finish_bootstrap(&mut self, header: LedgerHeader) -> Result<(), ValidatorError> {
        let hash = header.hash256();
        let seq = header.ledger_seq;
        let snapshot = self.ledger_mgr.anchor_bootstrap(hash, seq)?;
        self.open_view = self.ledger_mgr.new_open_view()?;
        let (tx_count, fee_levels) = closed_ledger_fee_levels(&snapshot.tx_map, &self.open_view);
        self.tx_queue
            .update_from_closed_ledger(tx_count, fee_levels);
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
            self.proposing,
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
        if self.cfg.standalone {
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
        for peer in self.overlay.peers().await.into_iter().take(8) {
            if peer.state == PeerState::Active && peer.addr.port() != 0 {
                endpoints_v2.push(TMEndpointV2 {
                    endpoint: peer.addr.to_string(),
                    hops: 1,
                });
            }
        }
        Some(TMEndpoints {
            version: 2,
            endpoints_v2,
        })
    }

    async fn gossip_endpoints(&mut self) {
        let Some(msg) = self.build_endpoints_message().await else {
            return;
        };
        let sent = self.overlay.broadcast(&PeerMessage::Endpoints(msg)).await;
        if sent > 0 {
            self.inc_tx("mtENDPOINTS", sent as u64);
        }
    }

    async fn handle_overlay_event(&mut self, ev: OverlayEvent) {
        match ev {
            OverlayEvent::PeerConnected(info) => {
                self.sync
                    .on_peer_connected(info.id, info.protocol_version, info.ledger_seq);
                self.sync
                    .on_peer_ready(self.now_mono_ms(), &self.overlay)
                    .await;
                let (_, lcl_hash) = self.ledger_mgr.lcl();
                if let Some(header) = self.ledger_mgr.get_header(&lcl_hash) {
                    let (first_seq, last_seq) = self.ledger_mgr.validated_seq_bounds();
                    let status = build_status_change(
                        self.proposing,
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
                if let Some(val) = &self.last_self_validation {
                    let tm_val = TMValidation {
                        validation: val.raw_bytes.clone(),
                        checked_signature: Some(true),
                        hops: Some(0),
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
            OverlayEvent::PeerDisconnected { peer_id, .. } => {
                self.sync.on_peer_disconnected(peer_id);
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
            PeerMessage::Endpoints(message) if !self.cfg.standalone && message.version == 2 => {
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
                    changed |= self
                        .validator_list
                        .ingest_peer_manifest(&manifest.stobject, &self.static_unl);
                }
                if changed {
                    self.refresh_validator_list();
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
                let take = batch.transactions.len().min(TX_BATCH_SLICE_CAP);
                let slice: Vec<_> = batch.transactions.drain(..take).collect();
                if !batch.transactions.is_empty() {
                    self.bulk_overlay_queue.push_front(OverlayEvent::Message {
                        peer_id,
                        public_key,
                        message: PeerMessage::Transactions(batch),
                    });
                }
                for tx_msg in slice {
                    self.handle_inbound_transaction(Some(peer_id), tx_msg).await;
                }
            }
            PeerMessage::ProposeSet(tm_prop) if self.bootstrap.is_none() => {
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
                if !self.seen_proposals.insert(sup_id) {
                    return;
                }
                match self.engine.peer_proposal(now_s, peer_prop) {
                    Ok(actions) => self.process_actions(actions).await,
                    Err(e) => debug!(?peer_id, error = %e, "ignoring invalid/untrusted proposal"),
                }
            }
            PeerMessage::Validation(tm_val) if self.bootstrap.is_none() => {
                let key = tm_val.key();
                if !self.seen_validations.insert(key) {
                    return;
                }
                let Ok(val) = SignedValidation::from_bytes(&tm_val.validation, now_s) else {
                    debug!(?peer_id, "ignoring malformed/invalid TMValidation");
                    return;
                };
                let actions = self.engine.peer_validation_verified(now_s, val);
                self.refresh_flag_pseudo_txs();
                self.process_actions_from(actions, Some(peer_id)).await;
            }
            PeerMessage::GetLedger(req) => {
                match self
                    .sync
                    .prepare_get_ledger_reply(peer_id, &req, &self.ledger_mgr)
                {
                    GetLedgerReply::Ready(reply) => {
                        if self.overlay.send_ledger_data(peer_id, reply).await.is_ok() {
                            self.inc_tx("mtLEDGER_DATA", 1);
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
                    warn!(hash = %done_hash, seq = done_seq, error = %e, "off-loop closed ledger storage failed");
                    let _ = self.ledger_mgr.mark_closed_persisted(done_hash);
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
        let actions = self.engine.on_ledger_acquired(now_s, now_ms, hdr);
        self.process_actions(actions).await;
    }

    fn admit_transaction(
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
            // Check the normal fee floor, signature, balance and sequence on a disposable view.
            // A fee below the floor must not enter either queue.
            let probe = engine.apply(&mut self.open_view.clone(), tx, flags)?;
            if !probe.applied {
                return Ok(probe);
            }
            let ter = if flags.contains(ApplyFlags::FAIL_HARD) {
                TER::TelInsufFeeP
            } else {
                self.tx_queue.enqueue(&self.open_view, id, tx, raw.to_vec())
            };
            return Ok(ApplyResult {
                ter,
                applied: false,
                meta: None,
                tx_id: id,
            });
        }
        let result = if self.engine.phase() == ConsensusPhase::Open {
            engine.apply(&mut self.open_view, tx, flags)?
        } else {
            engine.apply(&mut self.open_view.clone(), tx, flags)?
        };
        if result.applied {
            self.tx_queue.remove_applied(tx);
        }
        Ok(result)
    }

    async fn handle_inbound_transaction(
        &mut self,
        from_peer: Option<PeerId>,
        tx_msg: TMTransaction,
    ) {
        let tx_id = tx_msg.transaction_id();
        if self.seen_txs.contains(&tx_id) {
            return;
        }
        let Ok(tx_obj) = tx_msg.decode_stobject() else {
            return;
        };
        if is_pseudo_tx(&tx_obj) {
            return;
        }

        let outcome =
            self.admit_transaction(tx_id, &tx_msg.raw_transaction, &tx_obj, ApplyFlags::NONE);
        match outcome {
            Ok(r) if r.ter == TER::TerQueued => return,
            Ok(r) if r.applied => {
                self.held_txs.remove(&tx_id);
            }
            Ok(r) if r.ter.is_ter_retry() => {
                if self.held_txs.len() < 1024 {
                    self.held_txs
                        .entry(tx_id)
                        .or_insert_with(|| (tx_msg.raw_transaction, 6));
                }
                return;
            }
            _ => return,
        }

        let is_open = self.engine.phase() == ConsensusPhase::Open;
        let (acct, seq_proxy) = tx_account_seq(&tx_obj);
        if self.deferred_txs.len() >= MAX_OPEN_TXS {
            return;
        }
        if !is_open {
            let dup_slot = self
                .deferred_txs
                .values()
                .any(|(_, e_acct, e_seq)| *e_acct == acct && *e_seq == seq_proxy);
            if dup_slot {
                return;
            }
        }
        self.seen_txs.insert(tx_id);
        self.deferred_txs
            .insert(tx_id, (tx_msg.raw_transaction.clone(), acct, seq_proxy));
        if is_open {
            let _ = self.engine.submit_open_tx(tx_msg.raw_transaction.clone());
        }

        let relay = PeerMessage::Transaction(TMTransaction {
            raw_transaction: tx_msg.raw_transaction,
            status: TransactionStatus::TsCurrent,
            receive_timestamp: Some(u64::from(self.now_s())),
            deferred: Some(false),
        });
        let sent = if let Some(pid) = from_peer {
            self.overlay.broadcast_except(pid, &relay).await
        } else {
            self.overlay.broadcast(&relay).await
        };
        self.inc_tx("mtTRANSACTION", sent as u64);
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
                    self.ledger_mgr.insert_tx_set(tx_set);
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
                            .start_acquire_tx_set(hash, now_ms, &self.overlay)
                            .await;
                    }
                }
                ConsensusAction::BroadcastProposal(pp) | ConsensusAction::RelayProposal(pp) => {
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
                    };
                    let sent = self.overlay.broadcast_proposal(tm_prop).await;
                    self.inc_tx("mtPROPOSE_LEDGER", sent as u64);
                }
                ConsensusAction::ShareDisputedTx { tx_id, raw_tx } => {
                    self.seen_txs.insert(tx_id);
                    let sent = self
                        .overlay
                        .broadcast_transaction(TMTransaction {
                            raw_transaction: raw_tx,
                            status: TransactionStatus::TsCurrent,
                            receive_timestamp: Some(u64::from(now_s)),
                            deferred: Some(false),
                        })
                        .await;
                    self.inc_tx("mtTRANSACTION", sent as u64);
                }
                ConsensusAction::CloseLedger(req) => {
                    let close_started = Instant::now();
                    let close_res = self.ledger_mgr.close_ledger_deferred(&req).and_then(
                        |(outcome, prepared)| {
                            if let Some(job) = prepared {
                                let closed_hash = outcome.header.hash256();
                                let closed_seq = outcome.header.ledger_seq;
                                if let Some(tx) = self.store_tx.as_ref() {
                                    if self.pending_store_queue.is_empty() {
                                        match tx.try_send((closed_hash, closed_seq, job)) {
                                            Ok(()) => {}
                                            Err(std::sync::mpsc::TrySendError::Full(item)) => {
                                                if self.pending_store_queue.len()
                                                    < MAX_PENDING_STORE_QUEUE
                                                {
                                                    self.pending_store_queue.push_back(item);
                                                } else {
                                                    warn!(hash = %closed_hash, seq = closed_seq, "pending store queue saturated; dropping closed persist job");
                                                    let _ = self
                                                        .ledger_mgr
                                                        .mark_closed_persisted(closed_hash);
                                                }
                                            }
                                            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                                                warn!(hash = %closed_hash, seq = closed_seq, "ledger-writer channel disconnected");
                                                let _ = self
                                                    .ledger_mgr
                                                    .mark_closed_persisted(closed_hash);
                                            }
                                        }
                                    } else if self.pending_store_queue.len()
                                        < MAX_PENDING_STORE_QUEUE
                                    {
                                        self.pending_store_queue
                                            .push_back((closed_hash, closed_seq, job));
                                    } else {
                                        warn!(hash = %closed_hash, seq = closed_seq, "pending store queue saturated; dropping closed persist job");
                                        let _ = self.ledger_mgr.mark_closed_persisted(closed_hash);
                                    }
                                } else {
                                    let persisted = job.persist().map_err(|e| {
                                        xrpl_consensus::ConsensusError::ExecutionFailed(
                                            e.to_string(),
                                        )
                                    })?;
                                    self.ledger_mgr
                                        .mark_closed_persisted(persisted.hash)
                                        .map_err(|e| {
                                            xrpl_consensus::ConsensusError::ExecutionFailed(
                                                e.to_string(),
                                            )
                                        })?;
                                }
                            }
                            Ok(outcome)
                        },
                    );
                    self.last_close_ledger_ms =
                        u64::try_from(close_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    match close_res {
                        Ok(outcome) => {
                            let closed = outcome.header;
                            for tx_id in &outcome.applied_txs {
                                self.deferred_txs.remove(tx_id);
                                self.held_txs.remove(tx_id);
                            }
                            for tx_id in &outcome.failed_txs {
                                self.deferred_txs.remove(tx_id);
                                self.held_txs.remove(tx_id);
                            }
                            for tx_id in &outcome.retried_txs {
                                let removed_deferred =
                                    self.deferred_txs.remove(tx_id).map(|(raw, _, _)| raw);
                                if !self.held_txs.contains_key(tx_id) && self.held_txs.len() < 1024
                                {
                                    if let Some(raw_tx) = removed_deferred
                                        .or_else(|| req.tx_set.get(tx_id).map(|s| s.to_vec()))
                                    {
                                        self.held_txs.insert(*tx_id, (raw_tx, 6));
                                    }
                                }
                            }
                            let closed_hash = closed.hash256();
                            let closed_seq = closed.ledger_seq;
                            info!(
                                seq = closed_seq,
                                hash = %closed_hash,
                                tx_set_len = req.ordered_txs.len(),
                                applied = outcome.applied_txs.len(),
                                failed = outcome.failed_txs.len(),
                                retried = outcome.retried_txs.len(),
                                close_time = closed.close_time,
                                close_ms = self.last_close_ledger_ms,
                                "closed ledger"
                            );
                            let (first_seq, last_seq) = self.ledger_mgr.validated_seq_bounds();
                            self.overlay
                                .update_local_ledger(
                                    Some(closed_hash),
                                    Some(Hash256(closed.parent_hash)),
                                    Some(closed_seq),
                                )
                                .await;
                            let status = build_status_change(
                                self.proposing,
                                NodeEvent::NeAcceptedLedger,
                                &closed,
                                now_s,
                                first_seq,
                                last_seq.max(closed_seq),
                            );
                            let sent_status = self.overlay.broadcast_status(status).await;
                            self.inc_tx("mtSTATUS_CHANGE", sent_status as u64);

                            if xrpl_tx_engine::is_flag_ledger(closed_seq) {
                                self.update_negative_unl_for(&closed);
                            }
                            match self.engine.on_ledger_closed_with_amendments(
                                now_s,
                                now_ms,
                                closed.clone(),
                                outcome.validation_amendments,
                            ) {
                                Ok(post) => {
                                    queue.extend(post);
                                    if self.engine.phase() == ConsensusPhase::Accepted {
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
                                Err(e) => warn!(error = %e, "on_ledger_closed error"),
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
                ConsensusAction::BroadcastValidation(val) => {
                    let tm_val = TMValidation {
                        validation: val.raw_bytes.clone(),
                        checked_signature: Some(true),
                        hops: Some(0),
                    };
                    self.seen_validations.insert(tm_val.key());
                    self.last_self_validation = Some(val);
                    let sent = self.overlay.broadcast_validation(tm_val).await;
                    self.inc_tx("mtVALIDATION", sent as u64);
                }
                ConsensusAction::RelayValidation(val) => {
                    let tm_val = TMValidation {
                        validation: val.raw_bytes,
                        checked_signature: Some(true),
                        hops: Some(0),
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
                    if let Err(e) = self.ledger_mgr.mark_validated(ledger_hash, ledger_seq) {
                        warn!(error = %e, %ledger_hash, ledger_seq, "mark_validated failed");
                        continue;
                    }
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
                    if let Some(header) = self.ledger_mgr.get_header(&ledger_hash) {
                        let sub = self.engine.on_ledger_acquired(now_s, now_ms, header);
                        queue.extend(sub);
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
    }

    async fn apply_lcl_transition(&mut self, header: &LedgerHeader, backfill: bool) {
        let hash = header.hash256();
        let seq = header.ledger_seq;
        self.ledger_mgr.switch_lcl(hash, seq);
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

    async fn broadcast_promoted_txs(&mut self, promoted: Vec<(Hash256, Vec<u8>)>) {
        if promoted.is_empty() {
            return;
        }
        let now_s = self.now_s();
        for (_tx_id, raw_tx) in promoted {
            let sent = self
                .overlay
                .broadcast_transaction(TMTransaction {
                    raw_transaction: raw_tx,
                    status: TransactionStatus::TsCurrent,
                    receive_timestamp: Some(u64::from(now_s)),
                    deferred: Some(false),
                })
                .await;
            self.inc_tx("mtTRANSACTION", sent as u64);
        }
    }

    fn sync_open_view_to_engine(&mut self) -> Vec<(Hash256, Vec<u8>)> {
        let mut promoted = Vec::new();
        let prev = self.engine.prev_ledger().clone();
        let prev_hash = prev.hash256();
        self.ledger_mgr.switch_lcl(prev_hash, prev.ledger_seq);
        if let Ok(view) = self.ledger_mgr.new_open_view() {
            self.open_view = view;
            self.open_started = Instant::now();
        }
        if let Some(snap) = self.ledger_mgr.get_resident_snapshot(&prev_hash) {
            let (tx_count, fee_levels) = closed_ledger_fee_levels(&snap.tx_map, &self.open_view);
            self.tx_queue
                .update_from_closed_ledger(tx_count, fee_levels);
            self.update_negative_unl(&snap);
        } else {
            self.update_negative_unl_for(&prev);
        }
        self.refresh_flag_pseudo_txs();

        let replay_started = Instant::now();
        let replay_budget = Duration::from_millis(OPEN_VIEW_REPLAY_BUDGET_MS);

        if !self.deferred_txs.is_empty() || !self.held_txs.is_empty() {
            let pending = std::mem::take(&mut self.deferred_txs);
            let held = std::mem::take(&mut self.held_txs);

            struct CandidateTx {
                sort_key: ([u8; 20], SeqProxy, bool, Hash256),
                tx_id: Hash256,
                raw_tx: Vec<u8>,
                acct: AccountId,
                seq_proxy: SeqProxy,
                tx_obj: xrpl_codec::STObject,
                held_ttl: Option<u8>,
            }

            let mut candidates: Vec<CandidateTx> = Vec::with_capacity(pending.len() + held.len());
            for (tx_id, (raw_tx, acct, seq_proxy)) in pending {
                if let Ok(tx_obj) = deserialize(&raw_tx) {
                    let sort_key = (acct.0, seq_proxy, false, tx_id);
                    candidates.push(CandidateTx {
                        sort_key,
                        tx_id,
                        raw_tx,
                        acct,
                        seq_proxy,
                        tx_obj,
                        held_ttl: None,
                    });
                }
            }
            for (tx_id, (raw_tx, ttl)) in held {
                if let Ok(tx_obj) = deserialize(&raw_tx) {
                    let (acct, seq_proxy) = tx_account_seq(&tx_obj);
                    let sort_key = (acct.0, seq_proxy, true, tx_id);
                    candidates.push(CandidateTx {
                        sort_key,
                        tx_id,
                        raw_tx,
                        acct,
                        seq_proxy,
                        tx_obj,
                        held_ttl: Some(ttl),
                    });
                }
            }
            candidates.sort_by_key(|a| a.sort_key);

            let mut engine = TransactionEngine::new();
            if let Some(nid) = self.cfg.network_id {
                engine = engine.with_network_id(nid);
            }
            let mut iter = candidates.into_iter();
            while let Some(cand) = iter.next() {
                if replay_started.elapsed() >= replay_budget {
                    // Time-budget exceeded: preserve remaining candidates for the next open
                    // ledger instead of stalling the validator event loop.
                    match cand.held_ttl {
                        None => {
                            self.deferred_txs
                                .insert(cand.tx_id, (cand.raw_tx, cand.acct, cand.seq_proxy));
                        }
                        Some(ttl) if self.held_txs.len() < 1024 => {
                            self.held_txs.insert(cand.tx_id, (cand.raw_tx, ttl));
                        }
                        Some(_) => {}
                    }
                    for rest in iter {
                        match rest.held_ttl {
                            None => {
                                self.deferred_txs
                                    .insert(rest.tx_id, (rest.raw_tx, rest.acct, rest.seq_proxy));
                            }
                            Some(ttl) if self.held_txs.len() < 1024 => {
                                self.held_txs.insert(rest.tx_id, (rest.raw_tx, ttl));
                            }
                            Some(_) => {}
                        }
                    }
                    return promoted;
                }
                if self.tx_queue.escalated(&self.open_view, &cand.tx_obj) {
                    let _ = self.tx_queue.enqueue(
                        &self.open_view,
                        cand.tx_id,
                        &cand.tx_obj,
                        cand.raw_tx,
                    );
                    continue;
                }
                if let Ok(res) = engine.apply(&mut self.open_view, &cand.tx_obj, ApplyFlags::NONE) {
                    if res.applied {
                        self.seen_txs.insert(cand.tx_id);
                        let _ = self.engine.submit_open_tx(cand.raw_tx.clone());
                        if cand.held_ttl.is_some() {
                            promoted.push((cand.tx_id, cand.raw_tx.clone()));
                        }
                        self.deferred_txs
                            .insert(cand.tx_id, (cand.raw_tx, cand.acct, cand.seq_proxy));
                    } else if res.ter.is_ter_retry() && self.held_txs.len() < 1024 {
                        match cand.held_ttl {
                            None => {
                                self.held_txs.insert(cand.tx_id, (cand.raw_tx, 6));
                            }
                            Some(ttl) if ttl > 1 => {
                                self.held_txs.insert(cand.tx_id, (cand.raw_tx, ttl - 1));
                            }
                            Some(_) => {}
                        }
                    }
                }
            }
        }
        let mut engine = TransactionEngine::new();
        if let Some(nid) = self.cfg.network_id {
            engine = engine.with_network_id(nid);
        }
        let mut drained = self.tx_queue.drain(&self.open_view).into_iter();
        while let Some((id, item, tx)) = drained.next() {
            if replay_started.elapsed() >= replay_budget {
                self.tx_queue.requeue_unattempted(id, item);
                for (rid, ritem, _) in drained {
                    self.tx_queue.requeue_unattempted(rid, ritem);
                }
                break;
            }
            if self.tx_queue.escalated(&self.open_view, &tx) {
                self.tx_queue.retry(id, item);
                continue;
            }
            match engine.apply(&mut self.open_view, &tx, ApplyFlags::NONE) {
                Ok(res) if res.applied => {
                    self.held_txs.remove(&id);
                    self.seen_txs.insert(id);
                    let _ = self.engine.submit_open_tx(item.raw.clone());
                    promoted.push((id, item.raw.clone()));
                    let (acct, seq_proxy) = tx_account_seq(&tx);
                    self.deferred_txs.insert(id, (item.raw, acct, seq_proxy));
                }
                Ok(res) if res.ter.is_ter_retry() => self.tx_queue.retry(id, item),
                _ => {}
            }
        }
        promoted
    }

    async fn handle_command(&mut self, cmd: NodeCommand) {
        match cmd {
            NodeCommand::ServerInfo(reply) => {
                let _ = reply.send(Ok(self.build_server_info().await));
            }
            NodeCommand::ServerState(reply) => {
                let _ = reply.send(Ok(self.build_server_state().await));
            }
            NodeCommand::ConsensusInfo(reply) => {
                let _ = reply.send(Ok(self.build_consensus_info()));
            }
            NodeCommand::Fee(reply) => {
                let _ = reply.send(Ok(self.build_fee_rpc()));
            }
            NodeCommand::Telemetry(reply) => {
                let snap = self.build_telemetry().await;
                let _ = reply.send(snap);
            }
            NodeCommand::Ledger { params, reply } => {
                let _ = reply.send(self.handle_ledger_rpc(&params));
            }
            NodeCommand::LedgerCurrent(reply) => {
                let _ = reply.send(Ok(json!({
                    "status": "success",
                    "ledger_current_index": self.open_view.seq(),
                })));
            }
            NodeCommand::LedgerData { params, reply } => {
                let result =
                    self.resolve_target_ledger(&params, "validated")
                        .and_then(|(snap, open, _)| {
                            if open {
                                return Err(RpcError::lgr_not_found(
                                    "ledger_data requires a closed ledger",
                                ));
                            }
                            crate::history_rpc::ledger_data(&snap, &params)
                        });
                let _ = reply.send(result);
            }
            NodeCommand::LedgerEntry { params, reply } => {
                let result = self
                    .resolve_target_ledger(&params, "validated")
                    .and_then(|(snap, _, _)| crate::history_rpc::ledger_entry(&snap, &params));
                let _ = reply.send(result);
            }
            NodeCommand::Tx { params, reply } => {
                let _ = reply.send(crate::history_rpc::tx_lookup(&mut self.ledger_mgr, &params));
            }
            NodeCommand::AccountTx { params, reply } => {
                let _ = reply.send(crate::history_rpc::account_tx(
                    &mut self.ledger_mgr,
                    &params,
                ));
            }
            NodeCommand::AccountInfo { params, reply } => {
                let _ = reply.send(self.handle_account_info_rpc(&params));
            }
            NodeCommand::AccountObjects { params, reply } => {
                let result = self
                    .resolve_target_ledger(&params, "validated")
                    .and_then(|(snap, _, _)| crate::history_rpc::account_objects(&snap, &params));
                let _ = reply.send(result);
            }
            NodeCommand::AccountLines { params, reply } => {
                let result = self
                    .resolve_target_ledger(&params, "validated")
                    .and_then(|(snap, _, _)| crate::history_rpc::account_lines(&snap, &params));
                let _ = reply.send(result);
            }
            NodeCommand::BookOffers { params, reply } => {
                let result = self
                    .resolve_target_ledger(&params, "validated")
                    .and_then(|(snap, _, _)| crate::history_rpc::book_offers(&snap, &params));
                let _ = reply.send(result);
            }
            NodeCommand::Submit { params, reply } => {
                let res = if self.bootstrap.is_some() {
                    Err(RpcError::lgr_not_found("Waiting for the bootstrap ledger"))
                } else {
                    self.handle_submit_rpc(&params).await
                };
                let _ = reply.send(res);
            }
            NodeCommand::Feature { params, reply } => {
                let _ = reply.send(self.handle_feature_rpc(&params));
            }
            NodeCommand::ConnectPeer { addr, reply } => {
                let res = self
                    .overlay
                    .connect(addr)
                    .await
                    .map_err(ValidatorError::from);
                let _ = reply.send(res);
            }
        }
    }

    async fn build_server_info(&mut self) -> Value {
        let peers = self.overlay.peer_count().await;
        let (val_seq, val_hash) = self.ledger_mgr.validated();
        let val_header = self.ledger_mgr.get_header(&val_hash);
        let close_time = val_header.as_ref().map_or(0, |h| h.close_time);
        let fees = self.ledger_mgr.fees();
        let cinfo = self.engine.consensus_info();

        let server_state = self.server_state_str(peers, val_seq);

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
            })
            .unwrap_or_else(|| "none".to_owned());

        let mut info = json!({
            "build_version": format!("challenger-{}", env!("CARGO_PKG_VERSION")),
            "complete_ledgers": self.ledger_mgr.complete_ledgers(),
            "hostid": "xrpl-validator",
            "io_latency_ms": 0,
            "last_close": {
                "converge_time_s": (cinfo.prev_round_ms as f64) / 1000.0,
                "proposers": cinfo.peer_proposals,
            },
            "peers": peers,
            "pubkey_node": self.cfg.node_public_key.to_base58(),
            "pubkey_validator": pubkey_validator,
            "server_state": server_state,
            "uptime": self.boot_instant.elapsed().as_secs(),
            "validated_ledger": {
                "age": self.now_s().saturating_sub(close_time),
                "base_fee_xrp": (fees.base_drops as f64) / 1_000_000.0,
                "close_time": close_time,
                "hash": val_hash.to_string(),
                "reserve_base_xrp": (fees.reserve_base_drops as f64) / 1_000_000.0,
                "reserve_inc_xrp": (fees.reserve_increment_drops as f64) / 1_000_000.0,
                "seq": val_seq,
            },
            "validation_quorum": self.engine.validation_tracker().quorum(),
            "quorum": self.engine.validation_tracker().quorum(),
        });
        if let Some(nid) = self.cfg.network_id {
            if let Some(obj) = info.as_object_mut() {
                obj.insert("network_id".to_owned(), json!(nid));
            }
        }

        json!({
            "status": "success",
            "info": info,
        })
    }

    async fn build_server_state(&mut self) -> Value {
        let peers = self.overlay.peer_count().await;
        let (val_seq, val_hash) = self.ledger_mgr.validated();
        let val_header = self.ledger_mgr.get_header(&val_hash);
        let close_time = val_header.as_ref().map_or(0, |h| h.close_time);
        let fees = self.ledger_mgr.fees();
        let cinfo = self.engine.consensus_info();
        let server_state = self.server_state_str(peers, val_seq);

        let mut state = json!({
            "build_version": format!("challenger-{}", env!("CARGO_PKG_VERSION")),
            "complete_ledgers": self.ledger_mgr.complete_ledgers(),
            "io_latency_ms": 0,
            "last_close": {
                "converge_time": cinfo.prev_round_ms,
                "proposers": cinfo.peer_proposals,
            },
            "load_base": 256,
            "load_factor": 256,
            "peers": peers,
            "pubkey_node": self.cfg.node_public_key.to_base58(),
            "server_state": server_state,
            "uptime": self.boot_instant.elapsed().as_secs(),
            "validated_ledger": {
                "base_fee": fees.base_drops,
                "close_time": close_time,
                "hash": val_hash.to_string(),
                "reserve_base": fees.reserve_base_drops,
                "reserve_inc": fees.reserve_increment_drops,
                "seq": val_seq,
            },
            "validation_quorum": self.engine.validation_tracker().quorum(),
        });
        if let Some(nid) = self.cfg.network_id {
            if let Some(obj) = state.as_object_mut() {
                obj.insert("network_id".to_owned(), json!(nid));
            }
        }
        json!({
            "status": "success",
            "state": state,
        })
    }

    fn build_fee_rpc(&self) -> Value {
        let m = self.tx_queue.metrics(&self.open_view);
        json!({
            "status": "success",
            "current_ledger_size": m.current_ledger_size.to_string(),
            "current_queue_size": m.current_queue_size.to_string(),
            "expected_ledger_size": m.expected_ledger_size.to_string(),
            "max_queue_size": m.max_queue_size.to_string(),
            "ledger_current_index": self.open_view.seq(),
            "drops": {
                "base_fee": m.base_fee.to_string(),
                "median_fee": m.median_fee.to_string(),
                "minimum_fee": m.minimum_fee.to_string(),
                "open_ledger_fee": m.open_ledger_fee.to_string(),
            },
            "levels": {
                "median_level": m.median_level.to_string(),
                "minimum_level": m.minimum_level.to_string(),
                "open_ledger_level": m.open_ledger_level.to_string(),
                "reference_level": m.reference_level.to_string(),
            },
        })
    }

    fn build_consensus_info(&self) -> Value {
        let cinfo = self.engine.consensus_info();
        let (val_seq, _) = self.ledger_mgr.validated();
        json!({
            "status": "success",
            "info": {
                "phase": cinfo.phase.to_string(),
                "mode": cinfo.mode.to_string(),
                "proposing": cinfo.proposing,
                "proposers": cinfo.peer_proposals,
                "peer_proposals": cinfo.peer_proposals,
                "previous_proposers": cinfo.prev_proposers,
                "synched": cinfo.synched,
                "validating": cinfo.proposing && cinfo.synched,
                "ledger_seq": cinfo.ledger_seq,
                "prev_ledger_hash": cinfo.prev_ledger_hash.to_string(),
                "propose_seq": cinfo.propose_seq,
                "disputed_txs": cinfo.disputed_txs,
                "close_granularity": cinfo.close_resolution,
                "close_resolution": cinfo.close_resolution,
                "have_time_consensus": cinfo.have_time_consensus,
                "converge_percent": cinfo.converge_percent,
                "previous_mseconds": cinfo.prev_round_ms,
                "validated_ledger_seq": val_seq,
            }
        })
    }

    fn resolve_target_ledger(
        &mut self,
        params: &Value,
        default_label: &str,
    ) -> Result<(LedgerSnapshot, bool, bool), RpcError> {
        let has_hash = params.get("ledger_hash").is_some();
        let has_index = params.get("ledger_index").is_some();
        if has_hash && has_index {
            return Err(RpcError::invalid_params(
                "cannot specify both ledger_hash and ledger_index",
            ));
        }

        if let Some(hash_val) = params.get("ledger_hash") {
            let hash_str = hash_val
                .as_str()
                .ok_or_else(|| RpcError::invalid_params("ledger_hash must be a string"))?;
            let hash: Hash256 = hash_str
                .parse()
                .map_err(|_| RpcError::invalid_params("malformed ledger_hash"))?;
            let snap = self
                .ledger_mgr
                .get_snapshot(&hash)
                .map_err(|e| RpcError::lgr_not_found(e.to_string()))?
                .ok_or_else(|| RpcError::lgr_not_found("ledgerNotFound"))?;
            let validated = snap.header.validated;
            return Ok((snap, false, validated));
        }

        let idx_val = params.get("ledger_index");
        match idx_val {
            None => self.resolve_shortcut(default_label),
            Some(Value::String(s)) => {
                if let Ok(seq) = s.parse::<u32>() {
                    self.resolve_seq_snapshot(seq)
                } else {
                    self.resolve_shortcut(s)
                }
            }
            Some(Value::Number(num)) => {
                if let Some(seq_u64) = num.as_u64() {
                    let seq = u32::try_from(seq_u64).map_err(|_| {
                        RpcError::lgr_idx_malformed("ledger_index out of u32 range")
                    })?;
                    self.resolve_seq_snapshot(seq)
                } else {
                    Err(RpcError::lgr_idx_malformed("ledger_index must be >= 0"))
                }
            }
            Some(_) => Err(RpcError::lgr_idx_malformed("invalid ledger_index type")),
        }
    }

    fn resolve_shortcut(
        &mut self,
        shortcut: &str,
    ) -> Result<(LedgerSnapshot, bool, bool), RpcError> {
        match shortcut {
            "validated" => {
                let snap = self
                    .ledger_mgr
                    .validated_snapshot()
                    .map_err(|e| RpcError::lgr_not_found(e.to_string()))?;
                Ok((snap, false, true))
            }
            "closed" => {
                let snap = self
                    .ledger_mgr
                    .lcl_snapshot()
                    .map_err(|e| RpcError::lgr_not_found(e.to_string()))?;
                let validated = snap.header.validated;
                Ok((snap, false, validated))
            }
            "current" => {
                let snap = LedgerSnapshot {
                    header: self.open_view.header().clone(),
                    state_map: self.open_view.state_map().clone(),
                    tx_map: self.open_view.tx_map().clone(),
                };
                Ok((snap, true, false))
            }
            _ => Err(RpcError::lgr_idx_malformed(format!(
                "unknown ledger_index `{shortcut}`"
            ))),
        }
    }

    fn resolve_seq_snapshot(&mut self, seq: u32) -> Result<(LedgerSnapshot, bool, bool), RpcError> {
        if seq == 0 {
            return Err(RpcError::lgr_idx_malformed("ledger_index 0 is invalid"));
        }
        let snap = self
            .ledger_mgr
            .get_snapshot_by_seq(seq)
            .map_err(|e| RpcError::lgr_not_found(e.to_string()))?
            .ok_or_else(|| RpcError::lgr_not_found("ledgerNotFound"))?;
        let validated = snap.header.validated;
        Ok((snap, false, validated))
    }

    fn handle_ledger_rpc(&mut self, params: &Value) -> Result<Value, RpcError> {
        let (snap, is_open, validated) = self.resolve_target_ledger(params, "current")?;
        let full = params.get("full").and_then(Value::as_bool).unwrap_or(false);
        let transactions = full
            || params
                .get("transactions")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let expand = full
            || params
                .get("expand")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let accounts = full
            || params
                .get("accounts")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let binary = params
            .get("binary")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let seq = snap.header.ledger_seq;
        let hash_hex = hex::encode_upper(snap.header.hash);

        let mut ledger_map = serde_json::Map::new();
        ledger_map.insert(
            "account_hash".to_owned(),
            Value::String(hex::encode_upper(snap.header.account_hash)),
        );
        ledger_map.insert("close_flags".to_owned(), json!(snap.header.close_flags));
        ledger_map.insert("close_time".to_owned(), json!(snap.header.close_time));
        ledger_map.insert(
            "close_time_resolution".to_owned(),
            json!(snap.header.close_time_resolution),
        );
        ledger_map.insert("closed".to_owned(), Value::Bool(!is_open));
        ledger_map.insert("ledger_hash".to_owned(), Value::String(hash_hex.clone()));
        ledger_map.insert("ledger_index".to_owned(), json!(seq));
        ledger_map.insert(
            "parent_close_time".to_owned(),
            json!(snap.header.parent_close_time),
        );
        ledger_map.insert(
            "parent_hash".to_owned(),
            Value::String(hex::encode_upper(snap.header.parent_hash)),
        );
        ledger_map.insert(
            "total_coins".to_owned(),
            Value::String(snap.header.drops.to_string()),
        );
        ledger_map.insert(
            "transaction_hash".to_owned(),
            Value::String(hex::encode_upper(snap.header.tx_hash)),
        );

        if transactions {
            let mut txs_json = Vec::new();
            for (key, payload) in snap.tx_map.iter() {
                let tx_hash_hex = hex::encode_upper(key);
                if !expand {
                    txs_json.push(Value::String(tx_hash_hex));
                    continue;
                }
                let (tx_bytes, meta_bytes_opt) =
                    if snap.tx_map.kind() == SHAMapKind::TransactionWithMeta {
                        let mut slice = payload;
                        let txb = xrpl_codec::read_vl(&mut slice)
                            .map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                        let metab = xrpl_codec::read_vl(&mut slice)
                            .map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                        (txb, Some(metab))
                    } else {
                        (payload, None)
                    };

                if binary {
                    let mut item = serde_json::Map::new();
                    item.insert("hash".to_owned(), Value::String(tx_hash_hex));
                    item.insert("ledger_index".to_owned(), json!(seq));
                    item.insert("validated".to_owned(), Value::Bool(validated));
                    item.insert(
                        "tx_blob".to_owned(),
                        Value::String(hex::encode_upper(tx_bytes)),
                    );
                    if let Some(mb) = meta_bytes_opt {
                        item.insert("meta".to_owned(), Value::String(hex::encode_upper(mb)));
                    }
                    txs_json.push(Value::Object(item));
                } else {
                    let tx_obj =
                        deserialize(tx_bytes).map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                    let mut tx_json = stobject_to_json(&tx_obj)
                        .map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                    if let Some(m) = tx_json.as_object_mut() {
                        m.insert("hash".to_owned(), Value::String(tx_hash_hex.clone()));
                    }
                    let mut item = serde_json::Map::new();
                    item.insert("hash".to_owned(), Value::String(tx_hash_hex));
                    item.insert("ledger_index".to_owned(), json!(seq));
                    item.insert("validated".to_owned(), Value::Bool(validated));
                    item.insert("tx_json".to_owned(), tx_json);
                    if let Some(mb) = meta_bytes_opt {
                        let meta_obj =
                            deserialize(mb).map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                        let meta_json = stobject_to_json(&meta_obj)
                            .map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                        item.insert("meta".to_owned(), meta_json);
                    }
                    txs_json.push(Value::Object(item));
                }
            }
            ledger_map.insert("transactions".to_owned(), Value::Array(txs_json));
        }

        if accounts {
            let mut accts_json = Vec::new();
            for (key, payload) in snap.state_map.iter() {
                let key_hex = hex::encode_upper(key);
                if !expand {
                    accts_json.push(Value::String(key_hex));
                } else if binary {
                    accts_json.push(json!({
                        "index": key_hex,
                        "data": hex::encode_upper(payload),
                    }));
                } else {
                    let sle =
                        deserialize(payload).map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                    let mut sle_json =
                        stobject_to_json(&sle).map_err(|e| RpcError::bad_syntax(e.to_string()))?;
                    if let Some(m) = sle_json.as_object_mut() {
                        m.insert("index".to_owned(), Value::String(key_hex));
                    }
                    accts_json.push(sle_json);
                }
            }
            ledger_map.insert("accountState".to_owned(), Value::Array(accts_json));
        }

        let mut res = serde_json::Map::new();
        res.insert("status".to_owned(), Value::String("success".to_owned()));
        res.insert("validated".to_owned(), Value::Bool(validated));
        if is_open {
            res.insert("ledger_current_index".to_owned(), json!(seq));
        } else {
            res.insert("ledger_index".to_owned(), json!(seq));
            res.insert("ledger_hash".to_owned(), Value::String(hash_hex));
        }
        res.insert("ledger".to_owned(), Value::Object(ledger_map));
        Ok(Value::Object(res))
    }

    fn handle_account_info_rpc(&mut self, params: &Value) -> Result<Value, RpcError> {
        let acct_str = params
            .get("account")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::act_malformed("Missing field 'account'."))?;
        if acct_str.is_empty() {
            return Err(RpcError::act_malformed("Malformed account."));
        }
        let account_id = AccountId::from_base58(acct_str)
            .map_err(|_| RpcError::act_malformed("Account malformed."))?;

        let (snap, is_open, validated) = self.resolve_target_ledger(params, "validated")?;
        let rules = self
            .ledger_mgr
            .rules_for_snapshot(&snap)
            .map_err(|e| RpcError::bad_syntax(e.to_string()))?;
        let keylet = Keylet::account(&account_id);
        let view = OpenView::from_maps(
            snap.header.clone(),
            snap.state_map,
            snap.tx_map,
            rules,
            self.ledger_mgr.fees(),
            is_open,
        );
        let sle = view
            .read(&keylet)
            .map_err(|e| RpcError::act_not_found(e.to_string()))?
            .ok_or_else(|| RpcError::act_not_found("Account not found."))?;

        let flags = sle.get_u32(&sf::FLAGS).unwrap_or(0);
        let mut acct_data =
            stobject_to_json(&sle).map_err(|e| RpcError::bad_syntax(e.to_string()))?;
        if let Some(m) = acct_data.as_object_mut() {
            m.insert("index".to_owned(), Value::String(keylet.key.to_string()));
        }

        let account_flags = json!({
            "defaultRipple": (flags & LSF_DEFAULT_RIPPLE) != 0,
            "depositAuth": (flags & LSF_DEPOSIT_AUTH) != 0,
            "disableMasterKey": (flags & LSF_DISABLE_MASTER) != 0,
            "disallowIncomingXRP": (flags & LSF_DISALLOW_XRP) != 0,
            "globalFreeze": (flags & LSF_GLOBAL_FREEZE) != 0,
            "noFreeze": (flags & LSF_NO_FREEZE) != 0,
            "passwordSpent": (flags & LSF_PASSWORD_SPENT) != 0,
            "requireAuthorization": (flags & LSF_REQUIRE_AUTH) != 0,
            "requireDestinationTag": (flags & LSF_REQUIRE_DEST_TAG) != 0,
        });

        let mut res = serde_json::Map::new();
        res.insert("status".to_owned(), Value::String("success".to_owned()));
        res.insert("account_data".to_owned(), acct_data);
        res.insert("account_flags".to_owned(), account_flags);
        res.insert("validated".to_owned(), Value::Bool(validated));
        if is_open {
            res.insert(
                "ledger_current_index".to_owned(),
                json!(snap.header.ledger_seq),
            );
        } else {
            res.insert("ledger_index".to_owned(), json!(snap.header.ledger_seq));
            res.insert(
                "ledger_hash".to_owned(),
                Value::String(hex::encode_upper(snap.header.hash)),
            );
        }

        if params
            .get("signer_lists")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            let mut list = Vec::new();
            if let Ok(Some(sl_sle)) = view.read(&Keylet::signers(&account_id)) {
                if let Ok(sl_json) = stobject_to_json(&sl_sle) {
                    list.push(sl_json);
                }
            }
            res.insert("signer_lists".to_owned(), Value::Array(list));
        }

        Ok(Value::Object(res))
    }

    async fn handle_submit_rpc(&mut self, params: &Value) -> Result<Value, RpcError> {
        let tx_blob_hex = params
            .get("tx_blob")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("Missing field 'tx_blob'."))?;
        if tx_blob_hex.is_empty() || !tx_blob_hex.len().is_multiple_of(2) {
            return Err(RpcError::invalid_params("Invalid tx_blob hex."));
        }
        let raw_tx = hex::decode(tx_blob_hex)
            .map_err(|_| RpcError::invalid_params("Invalid hex in tx_blob."))?;
        let tx_obj = deserialize(&raw_tx)
            .map_err(|e| RpcError::invalid_transaction(format!("Invalid transaction: {e}")))?;
        let tx_id = transaction_id(&tx_obj)
            .map_err(|e| RpcError::invalid_transaction(format!("Invalid transaction ID: {e}")))?;
        let mut tx_json = stobject_to_json(&tx_obj)
            .map_err(|e| RpcError::invalid_transaction(format!("Invalid transaction JSON: {e}")))?;
        if let Some(m) = tx_json.as_object_mut() {
            m.insert("hash".to_owned(), Value::String(tx_id.to_string()));
        }

        let fail_hard = params
            .get("fail_hard")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let apply_flags = if fail_hard {
            ApplyFlags::FAIL_HARD
        } else {
            ApplyFlags::NONE
        };

        let is_open_phase = self.engine.phase() == ConsensusPhase::Open;
        let apply_res = self
            .admit_transaction(tx_id, &raw_tx, &tx_obj, apply_flags)
            .map_err(|e| RpcError::invalid_transaction(format!("Execution error: {e}")))?;

        let mut broadcast = false;
        let mut kept = apply_res.ter == TER::TerQueued;
        let enforce_fail_hard = fail_hard && !apply_res.ter.is_tes_success();
        if apply_res.applied && !enforce_fail_hard && self.deferred_txs.len() < MAX_OPEN_TXS {
            self.seen_txs.insert(tx_id);
            self.held_txs.remove(&tx_id);
            let (acct, seq_proxy) = tx_account_seq(&tx_obj);
            self.deferred_txs
                .insert(tx_id, (raw_tx.clone(), acct, seq_proxy));
            if is_open_phase {
                let _ = self.engine.submit_open_tx(raw_tx.clone());
            }
            kept = true;
            let sent = self
                .overlay
                .broadcast_transaction(TMTransaction {
                    raw_transaction: raw_tx.clone(),
                    status: TransactionStatus::TsNew,
                    receive_timestamp: Some(u64::from(self.now_s())),
                    deferred: Some(false),
                })
                .await;
            self.inc_tx("mtTRANSACTION", sent as u64);
            broadcast = sent > 0;
        } else if !fail_hard && !kept && apply_res.ter.is_ter_retry() {
            if self.held_txs.len() < 1024 {
                self.held_txs
                    .entry(tx_id)
                    .or_insert_with(|| (raw_tx.clone(), 6));
            }
            kept = self.held_txs.contains_key(&tx_id);
        }

        let accepted = apply_res.applied || broadcast || kept;
        let (val_seq, _) = self.ledger_mgr.validated();
        Ok(json!({
            "status": "success",
            "engine_result": apply_res.ter.token(),
            "engine_result_code": apply_res.ter.code(),
            "engine_result_message": apply_res.ter.human(),
            "tx_json": tx_json,
            "tx_blob": hex::encode_upper(&raw_tx),
            "accepted": accepted,
            "applied": apply_res.applied,
            "broadcast": broadcast,
            "queued": apply_res.ter == TER::TerQueued,
            "kept": kept,
            "validated_ledger_index": val_seq,
        }))
    }

    fn handle_feature_rpc(&mut self, params: &Value) -> Result<Value, RpcError> {
        if let Some(vetoed_val) = params.get("vetoed") {
            if !vetoed_val.is_boolean() {
                return Err(RpcError::invalid_params("'vetoed' must be a boolean"));
            }
            if params.get("feature").is_none() {
                return Err(RpcError::invalid_params(
                    "'vetoed' requires 'feature' parameter",
                ));
            }
        }

        let Some(feat_val) = params.get("feature") else {
            let mut res = self.ledger_mgr.amendment_table().feature_json(true);
            if let Some(obj) = res.as_object_mut() {
                obj.insert("status".to_owned(), Value::String("success".to_owned()));
            }
            return Ok(res);
        };

        let feat_str = feat_val
            .as_str()
            .ok_or_else(|| RpcError::invalid_params("'feature' must be a string"))?;

        let state = self
            .ledger_mgr
            .amendment_table()
            .get_state(feat_str)
            .cloned()
            .ok_or_else(|| RpcError::bad_feature(format!("Feature '{feat_str}' unknown.")))?;

        if let Some(vetoed) = params.get("vetoed").and_then(Value::as_bool) {
            let tbl = self.ledger_mgr.amendment_table_mut();
            if vetoed {
                tbl.apply_veto(state.id, state.name.as_deref());
            } else {
                let _ = tbl.apply_unveto(&state.id);
            }
        }

        let updated = self
            .ledger_mgr
            .amendment_table()
            .get_state(feat_str)
            .cloned()
            .unwrap_or(state);

        let full_map = self.ledger_mgr.amendment_table().feature_json(true);
        let id_hex = updated.id.to_string();
        let entry = full_map
            .get("features")
            .and_then(|f| f.get(&id_hex))
            .cloned()
            .unwrap_or_else(|| {
                json!({
                    "name": updated.name,
                    "supported": updated.supported,
                    "enabled": updated.enabled,
                })
            });

        let mut res = serde_json::Map::new();
        res.insert("status".to_owned(), Value::String("success".to_owned()));
        res.insert(id_hex, entry);
        Ok(Value::Object(res))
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

    fn inc_tx(&mut self, msg_type: &str, count: u64) {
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

    fn server_state_str(&self, peer_count: usize, val_seq: u32) -> &'static str {
        if self.bootstrap.is_some() {
            "syncing"
        } else if self.engine.mode() == ConsensusMode::WrongLedger {
            "connected"
        } else if self.proposing {
            if val_seq > 1 || self.cfg.standalone || peer_count > 0 {
                "validating"
            } else {
                "proposing"
            }
        } else {
            "full"
        }
    }

    async fn build_telemetry(&mut self) -> TelemetrySnapshot {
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

        let lcl_summary =
            header_to_summary(lcl_seq, lcl_hash, lcl_header.as_ref(), lcl_snap.as_ref());
        let val_summary =
            header_to_summary(val_seq, val_hash, val_header.as_ref(), val_snap.as_ref());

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
        let max_peer_seq = self.sync.max_peer_seq();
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
            validated_tip_lag_ledgers: max_peer_seq.saturating_sub(validated_seq),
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
            // maps inside the 500ms telemetry tick.
            state_leaf_count: 0,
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
    mut discovered: mpsc::Receiver<SocketAddr>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut first = true;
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
        for _ in 0..32 {
            let Ok(addr) = discovered.try_recv() else {
                break;
            };
            if addr != local_addr && !targets.contains(&addr) {
                if let Some((last_seen, _)) = learned.get_mut(&addr) {
                    *last_seen = now;
                } else if learned.len() < 128 {
                    learned.insert(addr, (now, now));
                }
            }
        }
        let mut candidates = Vec::new();
        if peers
            .iter()
            .filter(|p| p.direction == PeerDirection::Outbound)
            .count()
            < 24
        {
            for (&addr, (_, retry)) in learned
                .iter_mut()
                .filter(|(addr, (_, retry))| *retry <= now && !connected_addrs.contains(addr))
                .take(12)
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
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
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
            () = tokio::time::sleep(delay) => {}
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

fn tx_account_seq(tx_obj: &xrpl_codec::STObject) -> (AccountId, SeqProxy) {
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
    use xrpl_codec::{serialize, sign_transaction, STAmount, STObject, TransactionType};
    use xrpl_consensus::LedgerExecutor;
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
        overlay_cfg.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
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
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (telemetry_tx, _telemetry_rx) = watch::channel(None);
        let (validated_tip_tx, _validated_tip_rx) =
            watch::channel(build_published_tip(&ledger_mgr));
        let rpc_metrics = Arc::new(RpcRuntimeMetrics::default());
        let (compact_tx, compact_rx) = mpsc::channel(1);
        NodeRuntime {
            tx_queue: TxQueue::new(standalone),
            static_unl: cfg.validators.clone(),
            discovery_tx: mpsc::channel(1).0,
            bootstrap: None,
            validator_list: ValidatorList::default(),
            cfg,
            proposing: true,
            boot_instant: Instant::now(),
            ledger_mgr,
            engine,
            open_view,
            sync: SyncEngine::new(),
            store_tx: None,
            store_rx: mpsc::channel(1).1,
            store_thread: None,
            pending_store_queue: VecDeque::new(),
            pending_store_hashes: HashMap::new(),
            compact_tx,
            compact_rx,
            last_compaction_check: Instant::now(),
            compaction_in_flight: false,
            overlay,
            overlay_rx,
            consensus_overlay_queue: VecDeque::new(),
            bulk_overlay_queue: VecDeque::new(),
            get_ledger_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_GET_LEDGER_READS)),
            cmd_rx,
            shutdown_rx,
            telemetry_tx,
            validated_tip_tx,
            rpc_metrics,
            last_telemetry_publish: Instant::now() - Duration::from_secs(10),
            last_endpoints_gossip: Instant::now(),
            open_started: Instant::now(),
            establish_started: None,
            deferred_txs: BTreeMap::new(),
            held_txs: BTreeMap::new(),
            seen_txs: RotatingSet::new(MAX_SEEN_CACHE),
            seen_proposals: RotatingSet::new(MAX_SEEN_CACHE),
            seen_validations: RotatingSet::new(MAX_SEEN_CACHE),
            last_self_validation: None,
            overlay_rx_counts: seeded_overlay_counters(),
            overlay_tx_counts: seeded_overlay_counters(),
            event_loop_max_stall_ms: 0,
            event_loop_stalls: BTreeMap::new(),
            last_close_ledger_ms: 0,
            last_consensus_tick_ms: None,
            wrong_ledger_switches_total: 0,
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
        rt.deferred_txs.insert(id2, (raw2, acct2, seq2));
        rt.deferred_txs.insert(id1, (raw1, acct1, seq1));
        rt.held_txs.insert(id3, (raw3.clone(), 6));
        let promoted = rt.sync_open_view_to_engine();
        assert_eq!(promoted, vec![(id3, raw3)]);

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
        rt.deferred_txs.insert(id1, (raw1.clone(), acct1, seq1));
        rt.deferred_txs
            .insert(id_future, (raw_future.clone(), acct_f, seq_f));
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
        rt.deferred_txs.insert(id1, (raw1, acct1, seq1));
        rt.held_txs.insert(id2, (raw2.clone(), 6));
        rt.held_txs.insert(id_future, (raw_future.clone(), 6));

        let promoted = rt.sync_open_view_to_engine();
        assert_eq!(promoted, vec![(id2, raw2)]);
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
        let (reply, result) = oneshot::channel();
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
}
