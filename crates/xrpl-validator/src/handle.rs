//! Cloneable [`ValidatorHandle`], lock-free tip/telemetry publications, and off-loop RPC fast paths.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use xrpl_crypto::{Hash256, NodePublicKey};
use xrpl_overlay::PeerId;
use xrpl_shamap::LedgerHeader;

use crate::error::{RpcError, ValidatorError};
use crate::ledger_store::LedgerManager;
use crate::rpc::history::{self as history_rpc, AccountJsonCache, RecentTxCache};
use crate::rpc::RpcRuntimeMetrics;
use crate::telemetry::TelemetrySnapshot;

/// Maximum concurrent in-flight read-only JSON-RPC requests admitted by the RPC runtime.
const MAX_INFLIGHT_RPC_READS: usize = 256;
/// Maximum concurrent in-flight write/admin JSON-RPC requests admitted by the RPC runtime.
const MAX_INFLIGHT_RPC_WRITES: usize = 32;
/// Maximum concurrent off-loop `ledger` transaction-expansion requests so repeated
/// `transactions=true`/`expand=true` calls cannot saturate Tokio blocking threads or
/// starve the consensus loop on shared workers.
const MAX_CONCURRENT_LEDGER_TX_EXPANDS: usize = 8;
/// Maximum concurrent off-loop blocking fast-path RPC reads (`ledger_data`, `book_offers`,
/// `book_changes`, `transaction_entry`) so public floods cannot saturate Tokio's shared
/// blocking thread pool and starve sub-second consensus.
const MAX_CONCURRENT_RPC_BLOCKING_FASTPATHS: usize = 32;
/// Broadcast ring capacity for validated transactions on Mainnet.
pub(crate) const MAINNET_VALIDATED_TX_BROADCAST_CAP: usize = 16_384;
/// Broadcast ring capacity for validated transactions in sub-second high-TPS mode
/// (2x `SUBSECOND_MAX_OPEN_TXS` = 32,768 so back-to-back max-size ledgers never lag).
pub(crate) const SUBSECOND_VALIDATED_TX_BROADCAST_CAP: usize = 65_536;
/// Maximum approximate retained bytes across the validated-tx broadcast ring on Mainnet (64 MiB).
pub(crate) const MAINNET_VALIDATED_TX_BROADCAST_MAX_BYTES: usize = 64 * 1024 * 1024;
/// Maximum approximate retained bytes across the validated-tx broadcast ring in sub-second mode (256 MiB).
pub(crate) const SUBSECOND_VALIDATED_TX_BROADCAST_MAX_BYTES: usize = 256 * 1024 * 1024;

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
    pub rules: xrpl_tx_engine::Rules,
    pub fees: xrpl_tx_engine::FeeSettings,
    pub durable_seq: u32,
    pub durable_hash: Hash256,
    pub ledger_closed_envelope: Arc<[u8]>,
    pub ledger_header_envelope: Option<Arc<[u8]>>,
    pub header_raw_hex: Option<Arc<str>>,
    pub header_meta_json: Option<Arc<str>>,
    pub tx_store: Arc<dyn xrpl_nodestore::NodeStore>,
    pub recent_validated: Arc<[(u32, Hash256)]>,
    pub recent_snapshots: Arc<[(Arc<LedgerHeader>, Arc<xrpl_bonneville::StateSnapshot>)]>,
    pub network_id: Option<u32>,
    pub complete_ledgers: Arc<str>,
    pub validated_txn_count: Option<u32>,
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

pub(crate) fn build_published_tip(ledger_mgr: &LedgerManager) -> Arc<PublishedTip> {
    build_published_tip_with_prev(ledger_mgr, None).0
}

/// Builds a new [`PublishedTip`] without blocking on Bonneville `flat_lock`.
/// Returns `(tip, snapshot_contended)`; when `snapshot_contended` is `true`, immutable
/// snapshots from `prev` are carried over where valid and the caller should schedule a
/// non-blocking retry on `on_tick`.
pub(crate) fn build_published_tip_with_prev(
    ledger_mgr: &LedgerManager,
    prev: Option<&PublishedTip>,
) -> (Arc<PublishedTip>, bool) {
    let (validated_seq, validated_hash) = ledger_mgr.validated();
    let (lcl_seq, lcl_hash) = ledger_mgr.lcl();
    let (durable_seq, durable_hash) = ledger_mgr.durable_validated();
    let recent_validated: Arc<[(u32, Hash256)]> = ledger_mgr
        .recent_validated_window(1024)
        .into_boxed_slice()
        .into();

    // Capture the validated tip snapshot and up to 64 recent snapshots in a single
    // non-blocking Bonneville lock acquisition sharing one ArenaSnapshot.
    let mut batch_entries: Vec<(u32, Hash256)> =
        recent_validated.iter().rev().take(64).copied().collect();
    let tip_in_recent = batch_entries
        .first()
        .is_some_and(|&(s, h)| s == validated_seq && h == validated_hash);
    if !tip_in_recent && validated_seq > 0 {
        batch_entries.push((validated_seq, validated_hash));
    }

    let (recent_snapshots, validated_header, validated_snapshot, snapshot_contended) =
        if let Some(mut batch_snaps) = ledger_mgr.state_snapshots_for_entries_try(&batch_entries) {
            let extra_tip_snap = if !tip_in_recent && validated_seq > 0 {
                batch_snaps.pop().flatten()
            } else {
                None
            };
            let recent_snapshots: Arc<[(Arc<LedgerHeader>, Arc<xrpl_bonneville::StateSnapshot>)]> =
                batch_snaps
                    .into_iter()
                    .flatten()
                    .map(|(hdr, snap)| (Arc::new(hdr), snap))
                    .collect::<Vec<_>>()
                    .into_boxed_slice()
                    .into();
            let (validated_header, validated_snapshot) = if tip_in_recent {
                match recent_snapshots.first() {
                    Some((hdr, snap))
                        if hdr.ledger_seq == validated_seq && hdr.hash == validated_hash.0 =>
                    {
                        (Some(Arc::clone(hdr)), Some(Arc::clone(snap)))
                    }
                    _ => (ledger_mgr.get_header(&validated_hash).map(Arc::new), None),
                }
            } else if let Some((hdr, snap)) = extra_tip_snap {
                (Some(Arc::new(hdr)), Some(snap))
            } else {
                (ledger_mgr.get_header(&validated_hash).map(Arc::new), None)
            };
            (
                recent_snapshots,
                validated_header,
                validated_snapshot,
                false,
            )
        } else {
            // `flat_lock` is currently contended (e.g. background Bonneville compaction):
            // preserve previously published immutable snapshots so lock-free RPCs and `sign`
            // keep working until `on_tick` retries once the lock is released.
            let recent_snapshots = prev.map_or_else(
                || Vec::new().into_boxed_slice().into(),
                |p| Arc::clone(&p.recent_snapshots),
            );
            let (validated_header, validated_snapshot) = match prev {
                Some(p)
                    if p.validated_seq == validated_seq
                        && p.validated_hash == validated_hash
                        && p.validated_snapshot.is_some() =>
                {
                    (p.validated_header.clone(), p.validated_snapshot.clone())
                }
                _ => (ledger_mgr.get_header(&validated_hash).map(Arc::new), None),
            };
            (recent_snapshots, validated_header, validated_snapshot, true)
        };

    let ledger_closed_envelope: Arc<[u8]> = format!(
        "{{\"result\":{{\"ledger_hash\":\"{validated_hash}\",\"ledger_index\":{validated_seq},\"status\":\"success\"}}}}"
    )
    .into_bytes()
    .into();
    let (ledger_header_envelope, header_raw_hex, header_meta_json) =
        if let Some(hdr) = validated_header.as_deref() {
            let hdr_env = history_rpc::try_ledger_header_from_tip(hdr, true, &Value::Null)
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
    let complete_ledgers: Arc<str> = Arc::from(ledger_mgr.complete_ledgers());
    let validated_txn_count = ledger_mgr
        .get_cached_header_and_tx_map(&validated_hash)
        .map(|(_, tm)| u32::try_from(tm.len()).unwrap_or(u32::MAX));
    (
        Arc::new(PublishedTip {
            validated_seq,
            validated_hash,
            lcl_seq,
            lcl_hash,
            validated_header,
            validated_snapshot,
            rules: ledger_mgr.rules(),
            fees: ledger_mgr.fees(),
            durable_seq,
            durable_hash,
            ledger_closed_envelope,
            ledger_header_envelope,
            header_raw_hex,
            header_meta_json,
            tx_store: ledger_mgr.tx_store(),
            recent_validated,
            recent_snapshots,
            network_id: ledger_mgr.network_id(),
            complete_ledgers,
            validated_txn_count,
        }),
        snapshot_contended,
    )
}

fn parse_numeric_ledger_index(val: &Value) -> Option<u32> {
    match val {
        Value::Number(n) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
        Value::String(s) => s.parse::<u32>().ok(),
        _ => None,
    }
}

fn resolve_published_snapshot(
    params: &Value,
    tip: &PublishedTip,
) -> Option<(Arc<LedgerHeader>, Arc<xrpl_bonneville::StateSnapshot>)> {
    if params.get("ledger_hash").is_some() && params.get("ledger_index").is_some() {
        return None;
    }
    if targets_published_validated_tip(params, tip) {
        return Some((
            tip.validated_header.clone()?,
            tip.validated_snapshot.clone()?,
        ));
    }
    if let Some(hash) = params
        .get("ledger_hash")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Hash256>().ok())
    {
        return tip
            .recent_snapshots
            .iter()
            .find(|(h, _)| h.hash256() == hash)
            .cloned();
    }
    let seq = params
        .get("ledger_index")
        .and_then(parse_numeric_ledger_index)?;
    tip.recent_snapshots
        .iter()
        .find(|(h, _)| h.ledger_seq == seq)
        .cloned()
}

fn targets_published_validated_tip(params: &Value, tip: &PublishedTip) -> bool {
    if params.get("ledger_hash").is_some() && params.get("ledger_index").is_some() {
        return false;
    }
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
                || s.parse::<u32>().ok() == Some(tip.validated_seq)
        }
        Some(Value::Number(n)) => n.as_u64() == Some(u64::from(tip.validated_seq)),
        Some(_) => false,
    }
}

pub(crate) struct QueuedCommand {
    pub(crate) enqueued_at: Instant,
    pub(crate) cmd: NodeCommand,
}

pub(crate) enum NodeCommand {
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
    Simulate {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    RipplePathFind {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    NicheRpc {
        method: String,
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    SubmitMultisigned {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    Submit {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    SubmitPreverified {
        submit: Box<crate::rpc::handlers::PreverifiedSubmit>,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    SubmitBatchPreverified {
        items: Vec<Result<crate::rpc::handlers::PreverifiedSubmit, RpcError>>,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    Feature {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    Manifest {
        params: Value,
        reply: oneshot::Sender<Result<Value, RpcError>>,
    },
    ConnectPeer {
        addr: SocketAddr,
        reply: oneshot::Sender<Result<PeerId, ValidatorError>>,
    },
}

/// Lock-free byte-budgeted JSON payload for proposed (unvalidated) transaction WebSocket broadcasts.
/// Lock-free byte-budgeted JSON payload for proposed and validated transaction WebSocket
/// broadcasts. Tracks approximate retained bytes across the broadcast ring and live subscribers
/// via a shared `Arc<AtomicUsize>`, incremented on admission and decremented on last `Arc` drop.
#[derive(Debug)]
pub(crate) struct TrackedTxJson {
    text: String,
    accounted_bytes: usize,
    end_pos: u64,
    retained_bytes: Arc<std::sync::atomic::AtomicUsize>,
}

impl TrackedTxJson {
    #[must_use]
    pub(crate) const fn end_pos(&self) -> u64 {
        self.end_pos
    }
}

impl std::ops::Deref for TrackedTxJson {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.text
    }
}

impl Drop for TrackedTxJson {
    fn drop(&mut self) {
        self.retained_bytes
            .fetch_sub(self.accounted_bytes, Ordering::AcqRel);
    }
}

/// Pre-formatted proposed (unvalidated) transaction WebSocket item with pre-extracted
/// accounts so `accounts_proposed` filtering runs in O(k) without substring scanning.
#[derive(Debug, Clone)]
pub(crate) struct ProposedTxEvent {
    pub json: Arc<TrackedTxJson>,
    pub accounts: Arc<[xrpl_crypto::AccountId]>,
}

/// Pre-formatted validated transaction WebSocket item with pre-extracted affected accounts
/// and touched orderbook pairs (or a `Gap` sentinel when a validated ledger could not be
/// queued for streaming, signaling subscribers to disconnect and resync).
#[derive(Debug, Clone)]
pub(crate) enum ValidatedTxStreamItem {
    Event {
        json: Arc<TrackedTxJson>,
        accounts: Arc<[xrpl_crypto::AccountId]>,
        books: Arc<[(xrpl_codec::Issue, xrpl_codec::Issue)]>,
    },
    Gap,
}

const MAINNET_PROPOSED_TX_BROADCAST_MAX_BYTES: usize = 16 * 1024 * 1024;
const SUBSECOND_PROPOSED_TX_BROADCAST_MAX_BYTES: usize = 32 * 1024 * 1024;

/// Broadcast channels backing `rippled`-compatible WebSocket subscriptions.
#[derive(Debug, Clone)]
pub(crate) struct WsBroadcastChannels {
    pub proposed_tx_tx: tokio::sync::broadcast::Sender<ProposedTxEvent>,
    pub proposed_tx_retained_bytes: Arc<std::sync::atomic::AtomicUsize>,
    pub proposed_tx_max_bytes: usize,
    pub proposed_tx_published_bytes: Arc<std::sync::atomic::AtomicU64>,
    pub proposed_tx_evict_before: watch::Sender<u64>,
    pub validation_tx: tokio::sync::broadcast::Sender<Arc<String>>,
    pub validated_tx_tx: tokio::sync::broadcast::Sender<ValidatedTxStreamItem>,
    pub validated_tx_retained_bytes: Arc<std::sync::atomic::AtomicUsize>,
    pub validated_tx_max_bytes: usize,
    pub validated_tx_published_bytes: Arc<std::sync::atomic::AtomicU64>,
    pub validated_tx_evict_before: watch::Sender<u64>,
    pub consensus_phase_tx: tokio::sync::broadcast::Sender<Arc<String>>,
    pub server_status_tx: tokio::sync::broadcast::Sender<Arc<String>>,
    pub manifest_tx: tokio::sync::broadcast::Sender<Arc<String>>,
}

impl WsBroadcastChannels {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::new_for_mode(false)
    }

    pub(crate) fn new_for_mode(is_subsecond: bool) -> Self {
        let (proposed_cap, proposed_tx_max_bytes) = if is_subsecond {
            (16_384, SUBSECOND_PROPOSED_TX_BROADCAST_MAX_BYTES)
        } else {
            (2048, MAINNET_PROPOSED_TX_BROADCAST_MAX_BYTES)
        };
        let (validated_cap, validated_tx_max_bytes) = if is_subsecond {
            (
                SUBSECOND_VALIDATED_TX_BROADCAST_CAP,
                SUBSECOND_VALIDATED_TX_BROADCAST_MAX_BYTES,
            )
        } else {
            (
                MAINNET_VALIDATED_TX_BROADCAST_CAP,
                MAINNET_VALIDATED_TX_BROADCAST_MAX_BYTES,
            )
        };
        let (proposed_tx_tx, _) = tokio::sync::broadcast::channel::<ProposedTxEvent>(proposed_cap);
        let (proposed_tx_evict_before, _) = watch::channel::<u64>(0);
        let (validation_tx, _) = tokio::sync::broadcast::channel::<Arc<String>>(512);
        let (validated_tx_tx, _) =
            tokio::sync::broadcast::channel::<ValidatedTxStreamItem>(validated_cap);
        let (validated_tx_evict_before, _) = watch::channel::<u64>(0);
        let (consensus_phase_tx, _) = tokio::sync::broadcast::channel::<Arc<String>>(128);
        let (server_status_tx, _) = tokio::sync::broadcast::channel::<Arc<String>>(64);
        let (manifest_tx, _) = tokio::sync::broadcast::channel::<Arc<String>>(128);
        Self {
            proposed_tx_tx,
            proposed_tx_retained_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            proposed_tx_max_bytes,
            proposed_tx_published_bytes: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            proposed_tx_evict_before,
            validation_tx,
            validated_tx_tx,
            validated_tx_retained_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            validated_tx_max_bytes,
            validated_tx_published_bytes: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            validated_tx_evict_before,
            consensus_phase_tx,
            server_status_tx,
            manifest_tx,
        }
    }

    /// Returns the current cumulative published byte cursor and a watch receiver that
    /// advances when retained bytes cross half the budget so slow subscribers are evicted
    /// before the shared hard `Gap` backstop trips.
    #[must_use]
    pub(crate) fn subscribe_validated_tx_evict(&self) -> (u64, watch::Receiver<u64>) {
        (
            self.validated_tx_published_bytes.load(Ordering::Acquire),
            self.validated_tx_evict_before.subscribe(),
        )
    }

    /// Returns the current cumulative proposed-tx published byte cursor and a watch receiver
    /// that advances when retained bytes cross half the budget so stalled proposed-tx subscribers
    /// are evicted before they can pin the shared ring and throttle healthy subscribers.
    #[must_use]
    pub(crate) fn subscribe_proposed_tx_evict(&self) -> (u64, watch::Receiver<u64>) {
        (
            self.proposed_tx_published_bytes.load(Ordering::Acquire),
            self.proposed_tx_evict_before.subscribe(),
        )
    }

    fn reserve_tx_stream_budget(
        retained_bytes: &Arc<std::sync::atomic::AtomicUsize>,
        max_bytes: usize,
        published_bytes: &Arc<std::sync::atomic::AtomicU64>,
        accounted_bytes: usize,
    ) -> Option<(usize, u64)> {
        let mut cur = retained_bytes.load(Ordering::Acquire);
        let queued_bytes = loop {
            let next = cur.saturating_add(accounted_bytes);
            if next > max_bytes {
                return None;
            }
            match retained_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break next,
                Err(actual) => cur = actual,
            }
        };
        let end_pos = published_bytes
            .fetch_add(accounted_bytes as u64, Ordering::AcqRel)
            .saturating_add(accounted_bytes as u64);
        Some((queued_bytes, end_pos))
    }

    fn advance_evict_watermark(evict_before: &watch::Sender<u64>, target: u64) {
        let _ = evict_before.send_if_modified(|min| {
            if target > *min {
                *min = target;
                true
            } else {
                false
            }
        });
    }

    /// Publishes a proposed (unvalidated) transaction event if doing so stays within
    /// `proposed_tx_max_bytes`. Drops silently on overload (proposed streams are best-effort)
    /// and advances the proactive eviction watermark whenever retained bytes exceed half the cap.
    pub(crate) fn send_proposed_tx_budgeted(
        &self,
        mut text: String,
        accounts: Arc<[xrpl_crypto::AccountId]>,
    ) -> bool {
        if self.proposed_tx_tx.receiver_count() == 0 {
            return false;
        }
        text.shrink_to_fit();
        let accounted_bytes = text.capacity().saturating_add(
            accounts
                .len()
                .saturating_mul(std::mem::size_of::<xrpl_crypto::AccountId>()),
        );
        let half_budget = self.proposed_tx_max_bytes / 2;
        let Some((queued_bytes, end_pos)) = Self::reserve_tx_stream_budget(
            &self.proposed_tx_retained_bytes,
            self.proposed_tx_max_bytes,
            &self.proposed_tx_published_bytes,
            accounted_bytes,
        ) else {
            let pub_pos = self.proposed_tx_published_bytes.load(Ordering::Acquire);
            Self::advance_evict_watermark(
                &self.proposed_tx_evict_before,
                pub_pos.saturating_sub(half_budget as u64),
            );
            return false;
        };
        let json = Arc::new(TrackedTxJson {
            text,
            accounted_bytes,
            end_pos,
            retained_bytes: Arc::clone(&self.proposed_tx_retained_bytes),
        });
        let _ = self.proposed_tx_tx.send(ProposedTxEvent { json, accounts });
        if queued_bytes > half_budget {
            Self::advance_evict_watermark(
                &self.proposed_tx_evict_before,
                end_pos.saturating_sub(half_budget as u64),
            );
        }
        true
    }

    /// Publishes a validated transaction event if doing so stays within `validated_tx_max_bytes`.
    /// Returns `true` if published, or `false` (after emitting `ValidatedTxStreamItem::Gap`) if
    /// the byte budget would be exceeded.
    pub(crate) fn send_validated_tx_budgeted(
        &self,
        text: String,
        accounts: Arc<[xrpl_crypto::AccountId]>,
        books: Arc<[(xrpl_codec::Issue, xrpl_codec::Issue)]>,
    ) -> bool {
        let accounted_bytes = text
            .len()
            .saturating_add(
                accounts
                    .len()
                    .saturating_mul(std::mem::size_of::<xrpl_crypto::AccountId>()),
            )
            .saturating_add(
                books
                    .len()
                    .saturating_mul(std::mem::size_of::<(xrpl_codec::Issue, xrpl_codec::Issue)>()),
            );
        let Some((queued_bytes, end_pos)) = Self::reserve_tx_stream_budget(
            &self.validated_tx_retained_bytes,
            self.validated_tx_max_bytes,
            &self.validated_tx_published_bytes,
            accounted_bytes,
        ) else {
            let _ = self.validated_tx_tx.send(ValidatedTxStreamItem::Gap);
            return false;
        };
        let json = Arc::new(TrackedTxJson {
            text,
            accounted_bytes,
            end_pos,
            retained_bytes: Arc::clone(&self.validated_tx_retained_bytes),
        });
        let _ = self.validated_tx_tx.send(ValidatedTxStreamItem::Event {
            json,
            accounts,
            books,
        });
        if queued_bytes >= self.validated_tx_max_bytes / 2 {
            Self::advance_evict_watermark(
                &self.validated_tx_evict_before,
                end_pos.saturating_sub((self.validated_tx_max_bytes / 4) as u64),
            );
        }
        true
    }
}

/// Cloneable handle for querying and controlling a running [`crate::ValidatorNode`].
#[derive(Debug, Clone)]
pub struct ValidatorHandle {
    cmd_tx: mpsc::Sender<QueuedCommand>,
    admin_cmd_tx: mpsc::Sender<QueuedCommand>,
    shutdown_tx: watch::Sender<bool>,
    telemetry_rx: watch::Receiver<Option<Arc<CachedTelemetry>>>,
    ws_streams: WsBroadcastChannels,
    validated_tip_rx: watch::Receiver<Arc<PublishedTip>>,
    rpc_metrics: Arc<RpcRuntimeMetrics>,
    rpc_read_sem: Arc<Semaphore>,
    rpc_write_sem: Arc<Semaphore>,
    ledger_expand_sem: Arc<Semaphore>,
    rpc_blocking_fastpath_sem: Arc<Semaphore>,
    account_json_cache: Arc<AccountJsonCache>,
    recent_tx_cache: Arc<RecentTxCache>,
    local_peer_addr: SocketAddr,
    rpc_addr: Option<SocketAddr>,
    node_public_key: NodePublicKey,
    validator_public_key: Option<NodePublicKey>,
}

impl ValidatorHandle {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        cmd_tx: mpsc::Sender<QueuedCommand>,
        admin_cmd_tx: mpsc::Sender<QueuedCommand>,
        shutdown_tx: watch::Sender<bool>,
        telemetry_rx: watch::Receiver<Option<Arc<CachedTelemetry>>>,
        ws_streams: WsBroadcastChannels,
        validated_tip_rx: watch::Receiver<Arc<PublishedTip>>,
        rpc_metrics: Arc<RpcRuntimeMetrics>,
        recent_tx_cache: Arc<RecentTxCache>,
        local_peer_addr: SocketAddr,
        node_public_key: NodePublicKey,
        validator_public_key: Option<NodePublicKey>,
    ) -> Self {
        Self {
            cmd_tx,
            admin_cmd_tx,
            shutdown_tx,
            telemetry_rx,
            ws_streams,
            validated_tip_rx,
            rpc_metrics,
            rpc_read_sem: Arc::new(Semaphore::new(MAX_INFLIGHT_RPC_READS)),
            rpc_write_sem: Arc::new(Semaphore::new(MAX_INFLIGHT_RPC_WRITES)),
            ledger_expand_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_LEDGER_TX_EXPANDS)),
            rpc_blocking_fastpath_sem: Arc::new(Semaphore::new(
                MAX_CONCURRENT_RPC_BLOCKING_FASTPATHS,
            )),
            account_json_cache: Arc::new(AccountJsonCache::default()),
            recent_tx_cache,
            local_peer_addr,
            rpc_addr: None,
            node_public_key,
            validator_public_key,
        }
    }

    fn try_acquire_blocking_fastpath_permit(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, RpcError> {
        Arc::clone(&self.rpc_blocking_fastpath_sem)
            .try_acquire_owned()
            .map_err(|_| {
                RpcError::too_busy("Server is busy; too many concurrent blocking RPC reads.")
            })
    }

    pub(crate) fn set_rpc_addr(&mut self, addr: SocketAddr) {
        self.rpc_addr = Some(addr);
    }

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
                    || params.get("full").and_then(Value::as_bool).unwrap_or(false)
                    || params
                        .get("binary")
                        .is_some_and(|v| !v.is_null() && v.as_bool() != Some(false));
                let non_v1_api = params
                    .get("api_version")
                    .is_some_and(|v| !v.is_null() && v.as_u64() != Some(1));
                if want_extra || non_v1_api || self.cmd_tx.is_closed() {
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
            "account_info" => {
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
                let res = history_rpc::try_account_info_raw_cached(
                    meta_json,
                    snap,
                    &self.account_json_cache,
                    params,
                    out,
                )?;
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
        if method == "random" {
            return crate::rpc::niche::random_rpc();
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
        let is_write = matches!(
            method,
            "submit"
                | "submit_batch"
                | "submit_multisigned"
                | "feature"
                | "consensus_info"
                | "sign"
                | "sign_for"
                | "wallet_propose"
                | "channel_authorize"
        );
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
            let tip = self.validated_tip_rx.borrow().clone();
            let network_id = tip.network_id.unwrap_or(0);
            if let Some(res) =
                history_rpc::try_tx_lookup_cached(network_id, &self.recent_tx_cache, &params)
            {
                return res;
            }
            if !tip.recent_validated.is_empty() {
                let store = Arc::clone(&tip.tx_store);
                let recent = Arc::clone(&tip.recent_validated);
                let tx_cache = Arc::clone(&self.recent_tx_cache);
                let params_owned = params;
                return tokio::task::spawn_blocking(move || {
                    history_rpc::tx_lookup_from_store(
                        network_id,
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

        // Off-loop `account_tx` directly against `TxLedgerStore` and `RecentTxCache`
        // without touching the consensus loop or hydrating `state_map`.
        if method == "account_tx" {
            if self.cmd_tx.is_closed() {
                return Err(RpcError::bad_syntax("validator node has shut down"));
            }
            let tip = self.validated_tip_rx.borrow().clone();
            if let Some(&(min_recent, _)) = tip.recent_validated.first() {
                if account_tx_in_recent_window(&params, min_recent, tip.validated_seq) {
                    let store = Arc::clone(&tip.tx_store);
                    let recent = Arc::clone(&tip.recent_validated);
                    let tx_cache = Arc::clone(&self.recent_tx_cache);
                    let params_owned = params;
                    let network_id = tip.network_id.unwrap_or(0);
                    return tokio::task::spawn_blocking(move || {
                        history_rpc::account_tx_from_store(
                            network_id,
                            store.as_ref(),
                            tx_cache.as_ref(),
                            &recent,
                            &params_owned,
                        )
                    })
                    .await
                    .map_err(|_| RpcError::bad_syntax("RPC read worker panicked"))?;
                }
            }
        }

        // Off-loop `transaction_entry` directly against `RecentTxCache` and `TxLedgerStore`.
        if method == "transaction_entry" {
            if self.cmd_tx.is_closed() {
                return Err(RpcError::bad_syntax("validator node has shut down"));
            }
            let tx_hash = history_rpc::parse_transaction_entry_tx_hash(&params)?;
            let has_hash = params.get("ledger_hash").is_some();
            let has_index = params.get("ledger_index").is_some();
            if has_hash && has_index {
                return Err(RpcError::invalid_params(
                    "Specify at most one of 'ledger_hash' or 'ledger_index'.",
                ));
            }
            let tip = self.validated_tip_rx.borrow().clone();
            let (target_hash, is_validated) = if let Some(h_val) = params.get("ledger_hash") {
                let h_str = h_val
                    .as_str()
                    .ok_or_else(|| RpcError::invalid_params("Invalid field 'ledger_hash'."))?;
                if h_str.len() != 64 {
                    return Err(RpcError::invalid_params("Malformed 'ledger_hash'."));
                }
                let parsed = h_str
                    .parse::<Hash256>()
                    .map_err(|_| RpcError::invalid_params("Malformed 'ledger_hash'."))?;
                let validated = parsed == tip.validated_hash
                    || tip.recent_validated.iter().any(|(_, rh)| *rh == parsed);
                (Some(parsed), validated)
            } else if let Some(li_val) = params.get("ledger_index") {
                match li_val {
                    Value::String(s) if s == "validated" => {
                        if tip.validated_seq == 0 {
                            (None, false)
                        } else {
                            (Some(tip.validated_hash), true)
                        }
                    }
                    Value::String(s) if s == "closed" => {
                        if tip.lcl_seq == 0 {
                            (None, false)
                        } else {
                            (Some(tip.lcl_hash), tip.lcl_hash == tip.validated_hash)
                        }
                    }
                    Value::String(s) if s == "current" => (None, false),
                    Value::String(s) => {
                        let seq =
                            s.parse::<u32>().ok().filter(|&v| v > 0).ok_or_else(|| {
                                RpcError::invalid_params("Invalid 'ledger_index'.")
                            })?;
                        let hash = if seq == tip.validated_seq {
                            Some(tip.validated_hash)
                        } else {
                            tip.recent_validated
                                .iter()
                                .find(|(rseq, _)| *rseq == seq)
                                .map(|(_, h)| *h)
                        };
                        (hash, hash.is_some())
                    }
                    Value::Number(n) => {
                        let seq = n
                            .as_u64()
                            .and_then(|v| u32::try_from(v).ok())
                            .filter(|&v| v > 0)
                            .ok_or_else(|| RpcError::invalid_params("Invalid 'ledger_index'."))?;
                        let hash = if seq == tip.validated_seq {
                            Some(tip.validated_hash)
                        } else {
                            tip.recent_validated
                                .iter()
                                .find(|(rseq, _)| *rseq == seq)
                                .map(|(_, h)| *h)
                        };
                        (hash, hash.is_some())
                    }
                    _ => return Err(RpcError::invalid_params("Invalid 'ledger_index'.")),
                }
            } else if tip.validated_seq == 0 {
                (None, false)
            } else {
                (Some(tip.validated_hash), true)
            };
            let Some(ledger_hash) = target_hash else {
                return Err(RpcError::lgr_not_found("Ledger not found."));
            };
            let fastpath_permit = self.try_acquire_blocking_fastpath_permit()?;
            let store = Arc::clone(&tip.tx_store);
            let tx_cache = Arc::clone(&self.recent_tx_cache);
            let params_owned = params;
            return tokio::task::spawn_blocking(move || {
                let _fastpath_permit = fastpath_permit;
                history_rpc::transaction_entry_from_store(
                    store.as_ref(),
                    tx_cache.as_ref(),
                    ledger_hash,
                    tx_hash,
                    is_validated,
                    &params_owned,
                )
            })
            .await
            .map_err(|_| RpcError::bad_syntax("RPC read worker panicked"))?;
        }

        // Off-loop `book_changes` directly against `RecentTxCache` and `TxLedgerStore`.
        if method == "book_changes" {
            if self.cmd_tx.is_closed() {
                return Err(RpcError::bad_syntax("validator node has shut down"));
            }
            let has_hash = params.get("ledger_hash").is_some();
            let has_index = params.get("ledger_index").is_some();
            if has_hash && has_index {
                return Err(RpcError::invalid_params(
                    "Specify at most one of 'ledger_hash' or 'ledger_index'.",
                ));
            }
            let tip = self.validated_tip_rx.borrow().clone();
            let (target_hash, is_validated) = if let Some(h_val) = params.get("ledger_hash") {
                let h_str = h_val
                    .as_str()
                    .ok_or_else(|| RpcError::invalid_params("Invalid field 'ledger_hash'."))?;
                let parsed = h_str
                    .parse::<Hash256>()
                    .map_err(|_| RpcError::invalid_params("Malformed 'ledger_hash'."))?;
                let validated = parsed == tip.validated_hash
                    || tip.recent_validated.iter().any(|(_, rh)| *rh == parsed);
                (Some(parsed), validated)
            } else if let Some(li_val) = params.get("ledger_index") {
                match li_val {
                    Value::String(s) if s == "validated" || s == "closed" || s == "current" => {
                        (Some(tip.validated_hash), true)
                    }
                    Value::String(s) => {
                        let seq =
                            s.parse::<u32>().ok().filter(|&v| v > 0).ok_or_else(|| {
                                RpcError::invalid_params("Invalid 'ledger_index'.")
                            })?;
                        let hash = tip
                            .recent_validated
                            .iter()
                            .find(|(rseq, _)| *rseq == seq)
                            .map(|(_, h)| *h);
                        (hash, hash.is_some())
                    }
                    Value::Number(n) => {
                        let seq = n
                            .as_u64()
                            .and_then(|v| u32::try_from(v).ok())
                            .filter(|&v| v > 0)
                            .ok_or_else(|| RpcError::invalid_params("Invalid 'ledger_index'."))?;
                        let hash = tip
                            .recent_validated
                            .iter()
                            .find(|(rseq, _)| *rseq == seq)
                            .map(|(_, h)| *h);
                        (hash, hash.is_some())
                    }
                    _ => return Err(RpcError::invalid_params("Invalid 'ledger_index'.")),
                }
            } else {
                (Some(tip.validated_hash), true)
            };
            let Some(ledger_hash) = target_hash else {
                return Err(RpcError::lgr_not_found("Ledger not found."));
            };
            let fastpath_permit = self.try_acquire_blocking_fastpath_permit()?;
            let store = Arc::clone(&tip.tx_store);
            let tx_cache = Arc::clone(&self.recent_tx_cache);
            let res = tokio::task::spawn_blocking(move || {
                let _fastpath_permit = fastpath_permit;
                history_rpc::book_changes_from_store(
                    store.as_ref(),
                    tx_cache.as_ref(),
                    ledger_hash,
                    is_validated,
                )
            })
            .await
            .map_err(|_| RpcError::bad_syntax("RPC read worker panicked"))??;
            return res.ok_or_else(|| RpcError::lgr_not_found("Ledger not found."));
        }

        // Off-loop `nft_history` directly against `TxLedgerStore` and `RecentTxCache`.
        if method == "nft_history" {
            if self.cmd_tx.is_closed() {
                return Err(RpcError::bad_syntax("validator node has shut down"));
            }
            let tip = self.validated_tip_rx.borrow().clone();
            let store = Arc::clone(&tip.tx_store);
            let recent = Arc::clone(&tip.recent_validated);
            let tx_cache = Arc::clone(&self.recent_tx_cache);
            let params_owned = params;
            return tokio::task::spawn_blocking(move || {
                history_rpc::nft_history_from_store(
                    store.as_ref(),
                    tx_cache.as_ref(),
                    &recent,
                    &params_owned,
                )
            })
            .await
            .map_err(|_| RpcError::bad_syntax("RPC read worker panicked"))?;
        }

        // Lock-free `ledger` fast path (header-only inline, or `transactions: true` via
        // `RecentTxCache` inline hit / `TxLedgerStore` off-loop without ever hydrating the
        // 20M-object state SHAMap).
        if method == "ledger" {
            if self.cmd_tx.is_closed() {
                return Err(RpcError::bad_syntax("validator node has shut down"));
            }
            if params.get("ledger_hash").is_some() && params.get("ledger_index").is_some() {
                return Err(RpcError::invalid_params(
                    "Specify at most one of 'ledger_hash' or 'ledger_index'.",
                ));
            }
            let tip = self.validated_tip_rx.borrow().clone();
            if targets_published_validated_tip(&params, &tip) {
                if let Some(header) = tip.validated_header.as_deref() {
                    if let Some(res) =
                        history_rpc::try_ledger_header_from_tip(header, true, &params)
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
                    .and_then(parse_numeric_ledger_index)
                {
                    tip.recent_validated
                        .iter()
                        .find(|(s, _)| *s == seq)
                        .map(|(_, h)| *h)
                } else {
                    None
                };
                if let Some(ledger_hash) = target_hash {
                    let wants_txs = params
                        .get("transactions")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                        || params
                            .get("expand")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                    let expand_permit = if wants_txs {
                        Some(
                            Arc::clone(&self.ledger_expand_sem)
                                .try_acquire_owned()
                                .map_err(|_| {
                                    RpcError::too_busy(
                                        "Server is busy; too many concurrent ledger expansions.",
                                    )
                                })?,
                        )
                    } else {
                        None
                    };
                    let net_id = tip.network_id.unwrap_or(0);
                    let store = Arc::clone(&tip.tx_store);
                    let tx_cache = Arc::clone(&self.recent_tx_cache);
                    let params_owned = params.clone();
                    if let Some(val) = tokio::task::spawn_blocking(move || {
                        let _permit = expand_permit;
                        if let Some(res) = history_rpc::try_ledger_with_txs_cached(
                            tx_cache.as_ref(),
                            &ledger_hash,
                            true,
                            net_id,
                            &params_owned,
                        ) {
                            return res.map(Some);
                        }
                        history_rpc::ledger_with_txs_from_store(
                            store.as_ref(),
                            ledger_hash,
                            tx_cache.as_ref(),
                            true,
                            net_id,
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

        if method == "sign" {
            if self.cmd_tx.is_closed() {
                return Err(RpcError::bad_syntax("validator node has shut down"));
            }
            let tip = self.validated_tip_rx.borrow().clone();
            let snap_opt = resolve_published_snapshot(&params, &tip);
            let network_id = tip.network_id;
            let params_owned = params;
            return tokio::task::spawn_blocking(move || {
                let state_ref = snap_opt.as_ref().map(|(h, s)| (h.as_ref(), s.as_ref()));
                history_rpc::sign_rpc(&params_owned, state_ref, network_id)
            })
            .await
            .map_err(|_| RpcError::bad_syntax("RPC sign worker panicked"))?;
        }

        if method == "sign_for" {
            if self.cmd_tx.is_closed() {
                return Err(RpcError::bad_syntax("validator node has shut down"));
            }
            let network_id = self.validated_tip_rx.borrow().network_id;
            let params_owned = params;
            return tokio::task::spawn_blocking(move || {
                history_rpc::sign_for_rpc(&params_owned, network_id)
            })
            .await
            .map_err(|_| RpcError::bad_syntax("RPC sign_for worker panicked"))?;
        }

        if method == "wallet_propose" {
            if self.cmd_tx.is_closed() {
                return Err(RpcError::bad_syntax("validator node has shut down"));
            }
            let params_owned = params;
            return tokio::task::spawn_blocking(move || {
                history_rpc::wallet_propose_rpc(&params_owned)
            })
            .await
            .map_err(|_| RpcError::bad_syntax("RPC wallet_propose worker panicked"))?;
        }

        // Lock-free Bonneville snapshot read path for read-only methods targeting the
        // published validated tip (zero Mutex<FlatState>, zero consensus event loop hop).
        // Pure-RAM RecordCache hits run inline with zero `spawn_blocking` thread hop;
        // cold-disk misses automatically fall back to `spawn_blocking` so async workers
        // never block on disk I/O.
        if method == "channel_verify" {
            return crate::rpc::niche::channel_verify(&params);
        }
        if method == "channel_authorize" {
            return crate::rpc::niche::channel_authorize(&params);
        }
        if method == "version" {
            return Ok(crate::rpc::niche::version_rpc());
        }
        if method == "server_definitions" {
            return Ok(crate::rpc::niche::server_definitions_rpc(&params));
        }
        if matches!(
            method,
            "account_info"
                | "ledger_data"
                | "book_offers"
                | "ripple_path_find"
                | "simulate"
                | "ledger_entry"
                | "account_objects"
                | "account_lines"
        ) || crate::rpc::niche::is_niche_state_method(method)
        {
            if self.cmd_tx.is_closed() {
                return Err(RpcError::bad_syntax("validator node has shut down"));
            }
            let tip = self.validated_tip_rx.borrow().clone();
            let account_info_defaults_current_for_queue = method == "account_info"
                && params.get("queue").and_then(Value::as_bool) == Some(true)
                && params.get("ledger_hash").is_none()
                && params.get("ledger_index").is_none_or(Value::is_null);
            if !account_info_defaults_current_for_queue {
                if let Some((header, snap)) = resolve_published_snapshot(&params, &tip) {
                    let inline_hit = match method {
                        "account_info" => {
                            history_rpc::try_account_info_cached(&header, &snap, true, &params)
                        }
                        "ledger_entry" => {
                            history_rpc::try_ledger_entry_cached(&header, &snap, true, &params)
                        }
                        _ => None,
                    };
                    if let Some(res) = inline_hit {
                        return res;
                    }
                    let sim_permit = if method == "simulate" {
                        crate::rpc::simulate::validate_simulate_tx_blob_cap(&params)?;
                        Some(crate::rpc::simulate::acquire_simulate_permit()?)
                    } else {
                        None
                    };
                    let pf_permit = if method == "ripple_path_find" {
                        Some(crate::rpc::pathfind::acquire_pathfind_permit()?)
                    } else {
                        None
                    };
                    let dir_permit = if crate::rpc::niche::is_directory_scan_method(method) {
                        Some(crate::rpc::niche::try_acquire_directory_scan_permit()?)
                    } else {
                        None
                    };
                    let fastpath_permit = if matches!(method, "ledger_data" | "book_offers") {
                        Some(self.try_acquire_blocking_fastpath_permit()?)
                    } else {
                        None
                    };
                    let method_owned = method.to_owned();
                    let params_owned = params;
                    let rules = tip.rules.clone();
                    let fees = tip.fees;
                    let network_id = tip.network_id;
                    return tokio::task::spawn_blocking(move || {
                        let _fastpath_permit = fastpath_permit;
                        crate::rpc::niche::with_optional_directory_scan_permit(dir_permit, || {
                            match method_owned.as_str() {
                                "account_info" => history_rpc::account_info_from_snapshot(
                                    &header,
                                    &snap,
                                    true,
                                    &params_owned,
                                ),
                                "ledger_data" => history_rpc::ledger_data_from_snapshot(
                                    &header,
                                    &snap,
                                    true,
                                    &params_owned,
                                ),
                                "book_offers" => history_rpc::book_offers_from_snapshot(
                                    &header,
                                    &snap,
                                    true,
                                    &params_owned,
                                ),
                                "ripple_path_find" => match pf_permit.as_ref() {
                                    Some(permit) => {
                                        crate::rpc::pathfind::ripple_path_find_from_snapshot_with_permit(
                                            &header,
                                            snap,
                                            rules,
                                            fees,
                                            true,
                                            &params_owned,
                                            permit,
                                        )
                                    }
                                    None => Err(RpcError::bad_syntax("pathfind permit unavailable")),
                                },
                                "simulate" => match sim_permit.as_ref() {
                                    Some(permit) => {
                                        crate::rpc::simulate::simulate_from_snapshot_with_permit(
                                            &header,
                                            snap,
                                            rules,
                                            fees,
                                            network_id,
                                            true,
                                            &params_owned,
                                            permit,
                                        )
                                    }
                                    None => Err(RpcError::bad_syntax("simulate permit unavailable")),
                                },
                                "ledger_entry" => history_rpc::ledger_entry_from_snapshot(
                                    &header,
                                    &snap,
                                    true,
                                    &params_owned,
                                ),
                                "account_objects" => history_rpc::account_objects_from_snapshot(
                                    &header,
                                    &snap,
                                    true,
                                    &params_owned,
                                ),
                                "account_lines" => history_rpc::account_lines_from_snapshot(
                                    &header,
                                    &snap,
                                    true,
                                    &params_owned,
                                ),
                                m if crate::rpc::niche::is_niche_state_method(m) => {
                                    crate::rpc::niche::run_niche_from_snapshot(
                                        m,
                                        &header,
                                        snap,
                                        rules,
                                        fees,
                                        true,
                                        &params_owned,
                                    )
                                }
                                _ => Err(RpcError::bad_syntax("unsupported snapshot RPC method")),
                            }
                        })
                    })
                    .await
                    .map_err(|_| RpcError::bad_syntax("RPC read worker panicked"))?;
                }
            }
        }
        if method == "submit_batch" {
            let rules = self.validated_tip_rx.borrow().rules.clone();
            let items = tokio::task::spawn_blocking(move || {
                crate::rpc::handlers::decode_and_preverify_submit_batch(&params, Some(rules))
            })
            .await
            .map_err(|_| RpcError::bad_syntax("RPC submit_batch preverify worker panicked"))??;
            let (tx, rx) = oneshot::channel();
            match self.cmd_tx.try_send(QueuedCommand {
                enqueued_at: Instant::now(),
                cmd: NodeCommand::SubmitBatchPreverified { items, reply: tx },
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
                    return Err(RpcError::internal("Validator node is shutting down."));
                }
            }
            return rx
                .await
                .map_err(|_| RpcError::internal("Validator node dropped RPC reply."))?;
        }
        if method == "submit" && params.get("tx_blob").is_some() {
            let rules = self.validated_tip_rx.borrow().rules.clone();
            let preverified = tokio::task::spawn_blocking(move || {
                crate::rpc::handlers::decode_and_preverify_submit(&params, Some(rules))
            })
            .await
            .map_err(|_| RpcError::bad_syntax("RPC submit preverify worker panicked"))??;
            let (tx, rx) = oneshot::channel();
            self.try_enqueue_command(
                &self.cmd_tx,
                NodeCommand::SubmitPreverified {
                    submit: Box::new(preverified),
                    reply: tx,
                },
                "Node command queue is saturated; try again shortly.",
                || RpcError::internal("Validator node is shutting down."),
            )?;
            return rx
                .await
                .map_err(|_| RpcError::internal("Validator node dropped RPC reply."))?;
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
            "simulate" => NodeCommand::Simulate { params, reply: tx },
            "ripple_path_find" => NodeCommand::RipplePathFind { params, reply: tx },
            "submit_multisigned" => NodeCommand::SubmitMultisigned { params, reply: tx },
            "submit" => NodeCommand::Submit { params, reply: tx },
            "feature" => NodeCommand::Feature { params, reply: tx },
            "manifest" => NodeCommand::Manifest { params, reply: tx },
            m if crate::rpc::niche::is_niche_state_method(m) => NodeCommand::NicheRpc {
                method: m.to_owned(),
                params,
                reply: tx,
            },
            _ => {
                return Err(RpcError::unknown_cmd(format!("Unknown method `{method}`.")));
            }
        };
        let target_tx = if is_write {
            &self.admin_cmd_tx
        } else {
            &self.cmd_tx
        };
        self.try_enqueue_command(
            target_tx,
            cmd,
            "Node command queue is saturated; try again shortly.",
            || RpcError::bad_syntax("validator node has shut down"),
        )?;
        rx.await
            .map_err(|_| RpcError::bad_syntax("validator node dropped RPC reply"))?
    }

    fn try_enqueue_command(
        &self,
        tx: &mpsc::Sender<QueuedCommand>,
        cmd: NodeCommand,
        busy_msg: &'static str,
        closed_err: impl FnOnce() -> RpcError,
    ) -> Result<(), RpcError> {
        match tx.try_send(QueuedCommand {
            enqueued_at: Instant::now(),
            cmd,
        }) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.rpc_metrics
                    .rpc_requests_rejected_overload_total
                    .fetch_add(1, Ordering::Relaxed);
                Err(RpcError::too_busy(busy_msg))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(closed_err()),
        }
    }

    /// Fetches a comprehensive ground-level runtime telemetry snapshot.
    pub async fn telemetry(&self) -> Result<TelemetrySnapshot, RpcError> {
        let (tx, rx) = oneshot::channel();
        self.try_enqueue_command(
            &self.admin_cmd_tx,
            NodeCommand::Telemetry(tx),
            "Node admin command queue is saturated; try again shortly.",
            || RpcError::bad_syntax("validator node has shut down"),
        )?;
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .map_err(|_| RpcError::too_busy("telemetry request timed out; try again shortly."))?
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

    /// Subscribes to live admitted P2P mempool transactions (`transactions_proposed` / `accounts_proposed`).
    #[must_use]
    pub(crate) fn subscribe_proposed_txs(
        &self,
    ) -> tokio::sync::broadcast::Receiver<ProposedTxEvent> {
        self.ws_streams.proposed_tx_tx.subscribe()
    }

    /// Subscribes to proactive eviction notifications for lagging proposed-transaction subscribers.
    #[must_use]
    pub(crate) fn subscribe_proposed_tx_evict(&self) -> (u64, tokio::sync::watch::Receiver<u64>) {
        self.ws_streams.subscribe_proposed_tx_evict()
    }

    /// Subscribes to verified `validationReceived` events (`validations` stream).
    #[must_use]
    pub(crate) fn subscribe_validations(&self) -> tokio::sync::broadcast::Receiver<Arc<String>> {
        self.ws_streams.validation_tx.subscribe()
    }

    /// Subscribes to validated `transaction` events (`transactions` / `accounts` / `books` streams).
    #[must_use]
    pub(crate) fn subscribe_validated_txs(
        &self,
    ) -> tokio::sync::broadcast::Receiver<ValidatedTxStreamItem> {
        self.ws_streams.validated_tx_tx.subscribe()
    }

    /// Subscribes to proactive slow-consumer eviction watermarks for the validated-tx stream.
    #[must_use]
    pub(crate) fn subscribe_validated_tx_evict(&self) -> (u64, watch::Receiver<u64>) {
        self.ws_streams.subscribe_validated_tx_evict()
    }

    /// Subscribes to `consensusPhase` transitions (`consensus` stream).
    #[must_use]
    pub(crate) fn subscribe_consensus_phase(
        &self,
    ) -> tokio::sync::broadcast::Receiver<Arc<String>> {
        self.ws_streams.consensus_phase_tx.subscribe()
    }

    /// Subscribes to `serverStatus` transitions (`server` stream).
    #[must_use]
    pub(crate) fn subscribe_server_status(&self) -> tokio::sync::broadcast::Receiver<Arc<String>> {
        self.ws_streams.server_status_tx.subscribe()
    }

    /// Subscribes to verified `manifestReceived` events (`manifests` stream).
    #[must_use]
    pub(crate) fn subscribe_manifests(&self) -> tokio::sync::broadcast::Receiver<Arc<String>> {
        self.ws_streams.manifest_tx.subscribe()
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn proposed_tx_receiver_count(&self) -> usize {
        self.ws_streams.proposed_tx_tx.receiver_count()
    }

    /// Subscribes to instant validated-tip updates (fires immediately on ledger validation, zero telemetry-tick lag).
    #[must_use]
    pub(crate) fn subscribe_validated_tip(
        &self,
    ) -> tokio::sync::watch::Receiver<Arc<PublishedTip>> {
        self.validated_tip_rx.clone()
    }

    /// Dials an outbound peer address via the node's overlay manager.
    pub async fn connect_peer(&self, addr: SocketAddr) -> Result<PeerId, ValidatorError> {
        let (tx, rx) = oneshot::channel();
        self.admin_cmd_tx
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ValidatorConfig;
    use crate::node::ValidatorNode;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_handle_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "xrpl_handle_test_{label}_{}_{nanos}",
            std::process::id()
        ))
    }

    #[tokio::test]
    async fn admin_write_rpcs_not_starved_by_public_read_saturation_and_enforce_write_cap() {
        let dir = temp_handle_dir("admin_write_isolation");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.rpc_addr = None;
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        let running = ValidatorNode::start(cfg).await.unwrap();
        let handle = running.handle();

        // Exhaust all 256 public read permits.
        let _held_reads = handle
            .rpc_read_sem
            .acquire_many(MAX_INFLIGHT_RPC_READS as u32)
            .await
            .unwrap();

        // Public reads must now be shed with tooBusy.
        let read_err = handle
            .call_rpc("server_info", json!({}))
            .await
            .expect_err("public read must be rejected when rpc_read_sem is exhausted");
        assert_eq!(read_err.error, "tooBusy");

        // Admin/write methods must NOT be starved by public read saturation.
        let ci = handle.call_rpc("consensus_info", json!({})).await;
        assert!(
            ci.as_ref().is_ok_and(|v| v["status"] == "success"),
            "consensus_info must succeed under public read saturation: {ci:?}"
        );
        for method in ["submit_multisigned", "sign", "channel_authorize"] {
            let res = handle.call_rpc(method, json!({})).await;
            if let Err(ref e) = res {
                assert_ne!(
                    e.error, "tooBusy",
                    "{method} must not return tooBusy when only rpc_read_sem is exhausted"
                );
            }
        }

        // Now exhaust all 32 write/admin permits and verify every admin/write method
        // enforces MAX_INFLIGHT_RPC_WRITES.
        let _held_writes = handle
            .rpc_write_sem
            .acquire_many(MAX_INFLIGHT_RPC_WRITES as u32)
            .await
            .unwrap();
        for method in [
            "submit_multisigned",
            "consensus_info",
            "sign",
            "channel_authorize",
        ] {
            let err = handle
                .call_rpc(method, json!({}))
                .await
                .expect_err("write/admin RPC must return tooBusy when rpc_write_sem is full");
            assert_eq!(err.error, "tooBusy", "expected tooBusy for {method}");
        }

        drop(_held_writes);
        drop(_held_reads);
        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn call_rpc_raw_delegates_ledger_data_and_book_offers_and_respects_read_sem() {
        let dir = temp_handle_dir("raw_delegation");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.rpc_addr = None;
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        let running = ValidatorNode::start(cfg).await.unwrap();
        let handle = running.handle();

        let ledger_data_params = json!({ "binary": true });
        let book_offers_params = json!({
            "taker_gets": { "currency": "XRP" },
            "taker_pays": { "currency": "USD", "issuer": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh" }
        });

        let mut out = Vec::new();
        assert!(
            handle
                .call_rpc_raw("ledger_data", &ledger_data_params, &mut out)
                .is_none(),
            "call_rpc_raw must delegate ledger_data to call_rpc"
        );
        assert!(
            handle
                .call_rpc_raw("book_offers", &book_offers_params, &mut out)
                .is_none(),
            "call_rpc_raw must delegate book_offers to call_rpc"
        );

        // Exhaust rpc_read_sem and verify both methods are shed with tooBusy.
        let _held_reads = handle
            .rpc_read_sem
            .acquire_many(MAX_INFLIGHT_RPC_READS as u32)
            .await
            .unwrap();
        let ld_err = handle
            .call_rpc("ledger_data", ledger_data_params)
            .await
            .expect_err("ledger_data must return tooBusy when rpc_read_sem is exhausted");
        assert_eq!(ld_err.error, "tooBusy");
        let bo_err = handle
            .call_rpc("book_offers", book_offers_params)
            .await
            .expect_err("book_offers must return tooBusy when rpc_read_sem is exhausted");
        assert_eq!(bo_err.error, "tooBusy");

        drop(_held_reads);
        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn numeric_string_ledger_index_targets_validated_tip_and_account_tx_offloads() {
        let dir = temp_handle_dir("str_ledger_index");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.rpc_addr = None;
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        let running = ValidatorNode::start(cfg).await.unwrap();
        let handle = running.handle();

        // 1. targets_published_validated_tip must recognize numeric-string ledger_index.
        let tip = handle.validated_tip_rx.borrow().clone();
        let tip_seq_str = tip.validated_seq.to_string();
        assert!(targets_published_validated_tip(
            &json!({ "ledger_index": tip_seq_str }),
            &tip
        ));
        assert!(!targets_published_validated_tip(
            &json!({ "ledger_index": (tip.validated_seq + 1).to_string() }),
            &tip
        ));

        // 2. Public `ledger` with numeric-string ledger_index + transactions + expand succeeds.
        let ledger_res = handle
            .call_rpc(
                "ledger",
                json!({
                    "ledger_index": tip.validated_seq.to_string(),
                    "transactions": true,
                    "expand": true
                }),
            )
            .await
            .unwrap();
        assert_eq!(ledger_res["status"], "success");
        assert_eq!(ledger_res["validated"], true);
        assert_eq!(ledger_res["ledger_index"], tip.validated_seq);

        // 3. Direct NodeCommand::Ledger (non-open) and NodeCommand::AccountTx succeed off-loop.
        let (tx, rx) = oneshot::channel();
        handle
            .cmd_tx
            .send(QueuedCommand {
                enqueued_at: Instant::now(),
                cmd: NodeCommand::Ledger {
                    params: json!({
                        "ledger_index": tip.validated_seq.to_string(),
                        "transactions": true,
                        "expand": true
                    }),
                    reply: tx,
                },
            })
            .await
            .unwrap();
        let cmd_ledger = rx.await.unwrap().unwrap();
        assert_eq!(cmd_ledger["status"], "success");
        assert_eq!(cmd_ledger["ledger_index"], tip.validated_seq);

        let (tx, rx) = oneshot::channel();
        handle
            .cmd_tx
            .send(QueuedCommand {
                enqueued_at: Instant::now(),
                cmd: NodeCommand::AccountTx {
                    params: json!({
                        "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                        "ledger_index_min": -1,
                        "ledger_index_max": -1
                    }),
                    reply: tx,
                },
            })
            .await
            .unwrap();
        let cmd_acct_tx = rx.await.unwrap().unwrap();
        assert_eq!(cmd_acct_tx["status"], "success");
        assert!(cmd_acct_tx["transactions"].is_array());

        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn call_rpc_raw_rejects_binary_ledger_and_conflicting_ledger_specifiers() {
        let dir = temp_handle_dir("raw_binary_and_conflict");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.rpc_addr = None;
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        let running = ValidatorNode::start(cfg).await.unwrap();
        let handle = running.handle();
        let tip = handle.validated_tip_rx.borrow().clone();
        let tip_hash = tip.validated_hash.to_string();

        // 1. `ledger` with `binary: true` must bypass call_rpc_raw JSON envelope and return binary ledger_data.
        let mut out = Vec::new();
        assert!(
            handle
                .call_rpc_raw("ledger", &json!({ "binary": true }), &mut out)
                .is_none(),
            "call_rpc_raw must not serve JSON envelope when binary=true"
        );
        let bin_res = handle
            .call_rpc("ledger", json!({ "binary": true }))
            .await
            .unwrap();
        assert_eq!(bin_res["status"], "success");
        assert!(
            bin_res["ledger"]["ledger_data"].is_string(),
            "binary=true ledger RPC must return hex ledger_data, got {bin_res}"
        );

        // 2. Specifying both `ledger_hash` and `ledger_index` must bypass call_rpc_raw and fail with invalidParams.
        let conflicting = json!({ "ledger_hash": tip_hash, "ledger_index": 999_999 });
        assert!(!targets_published_validated_tip(&conflicting, &tip));
        assert!(handle
            .call_rpc_raw("ledger", &conflicting, &mut out)
            .is_none());
        let err = handle
            .call_rpc("ledger", conflicting)
            .await
            .expect_err("conflicting ledger_hash + ledger_index must fail");
        assert_eq!(err.error, "invalidParams");

        let conflicting_acct = json!({
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "ledger_hash": tip_hash,
            "ledger_index": 999_999
        });
        assert!(handle
            .call_rpc_raw("account_info", &conflicting_acct, &mut out)
            .is_none());

        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn account_info_current_and_queue_run_off_loop_with_parity() {
        let dir = temp_handle_dir("acct_info_current_queue");
        let ini = format!(
            "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
            dir.display(),
            dir.display()
        );
        let mut cfg = ValidatorConfig::from_ini_str(&ini, &dir).unwrap();
        cfg.rpc_addr = None;
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.standalone = true;
        cfg.start_fresh = true;
        let running = ValidatorNode::start(cfg).await.unwrap();
        let handle = running.handle();
        let genesis = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";

        // 1. ledger_index: "current" + signer_lists: true (v1)
        let cur_res = handle
            .call_rpc(
                "account_info",
                json!({
                    "account": genesis,
                    "ledger_index": "current",
                    "signer_lists": true
                }),
            )
            .await
            .unwrap();
        assert_eq!(cur_res["status"], "success");
        assert_eq!(cur_res["validated"], false);
        assert!(cur_res["ledger_current_index"].is_u64());
        assert!(cur_res.get("ledger_hash").is_none());
        assert!(cur_res["account_data"]["signer_lists"].is_array());

        // 2. queue: true + signer_lists: true (v2) defaults to current ledger
        let queue_res = handle
            .call_rpc(
                "account_info",
                json!({
                    "account": genesis,
                    "queue": true,
                    "signer_lists": true,
                    "api_version": 2
                }),
            )
            .await
            .unwrap();
        assert_eq!(queue_res["status"], "success");
        assert_eq!(queue_res["validated"], false);
        assert!(queue_res["ledger_current_index"].is_u64());
        assert_eq!(queue_res["queue_data"]["txn_count"], 0);
        assert!(queue_res["signer_lists"].is_array());

        // 3. queue: true with explicit validated ledger must fail with invalidParams
        let err = handle
            .call_rpc(
                "account_info",
                json!({
                    "account": genesis,
                    "queue": true,
                    "ledger_index": "validated"
                }),
            )
            .await
            .expect_err("queue=true on validated ledger must fail");
        assert_eq!(err.error, "invalidParams");

        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn account_tx_recent_window_requires_effective_start_within_recent_bounds() {
        let min_recent = 5_000;
        let validated_seq = 6_023;
        // Omitted / -1 for both min and max stays in the recent window.
        assert!(account_tx_in_recent_window(
            &json!({}),
            min_recent,
            validated_seq
        ));
        assert!(account_tx_in_recent_window(
            &json!({"ledger_index_min": -1, "ledger_index_max": -1}),
            min_recent,
            validated_seq
        ));
        // Omitted / -1 min with max >= validated_seq stays in the recent window.
        assert!(account_tx_in_recent_window(
            &json!({"ledger_index_min": -1, "ledger_index_max": 6_023}),
            min_recent,
            validated_seq
        ));
        assert!(account_tx_in_recent_window(
            &json!({"ledger_index_max": 6_050}),
            min_recent,
            validated_seq
        ));
        // Omitted / -1 min with max < validated_seq and end - 1023 < min_recent must NOT bypass NodeCommand::AccountTx.
        assert!(!account_tx_in_recent_window(
            &json!({"ledger_index_min": -1, "ledger_index_max": 6_022}),
            min_recent,
            validated_seq
        ));
        assert!(!account_tx_in_recent_window(
            &json!({"ledger_index_max": 5_500}),
            min_recent,
            validated_seq
        ));
        // Omitted / -1 min with end.saturating_sub(1023) >= min_recent is safe.
        assert!(account_tx_in_recent_window(
            &json!({"ledger_index_min": -1, "ledger_index_max": 6_023}),
            min_recent,
            6_500
        ));
        // Explicit bounds >= min_recent stay in the recent window; below min_recent fall through.
        assert!(account_tx_in_recent_window(
            &json!({"ledger_index_min": 5_000, "ledger_index_max": 5_500}),
            min_recent,
            validated_seq
        ));
        assert!(!account_tx_in_recent_window(
            &json!({"ledger_index_min": 4_999, "ledger_index_max": 5_500}),
            min_recent,
            validated_seq
        ));
        assert!(!account_tx_in_recent_window(
            &json!({"ledger_index_min": 5_000, "ledger_index_max": 4_999}),
            min_recent,
            validated_seq
        ));
    }

    #[tokio::test]
    async fn cached_ledger_expansion_runs_off_loop_and_enforces_concurrency_gate() {
        let dir = std::env::temp_dir().join(format!(
            "xrpl-handle-expand-gate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = crate::config::ValidatorConfig::default_for_standalone();
        cfg.node_db.path = Some(dir.clone());
        cfg.resolved_node_db_path = dir.clone();
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.rpc_addr = None;

        let running = crate::ValidatorNode::start(cfg).await.unwrap();
        let handle = running.handle();
        let tip = handle.validated_tip_rx.borrow().clone();
        let header = tip.validated_header.as_deref().unwrap().clone();
        let lgr_hash = tip.validated_hash;

        // Seed RecentTxCache with a synthetic 500-tx validated ledger.
        let mut tx_map = xrpl_shamap::SHAMap::new(xrpl_shamap::SHAMapKind::TransactionWithMeta);
        let acct = xrpl_crypto::AccountId([0x11; 20]);
        for i in 0u32..500 {
            let mut tx = xrpl_codec::STObject::new();
            tx.set_u16(
                xrpl_codec::sf::TRANSACTION_TYPE,
                xrpl_codec::TransactionType::AccountSet as u16,
            )
            .unwrap();
            tx.set_account(xrpl_codec::sf::ACCOUNT, acct).unwrap();
            tx.set_u32(xrpl_codec::sf::SEQUENCE, i + 1).unwrap();
            tx.set_amount(xrpl_codec::sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
                .unwrap();
            let tx_bytes = xrpl_codec::serialize(&tx).unwrap();

            let mut meta = xrpl_codec::STObject::new();
            meta.set_u32(xrpl_codec::sf::TRANSACTION_INDEX, i).unwrap();
            meta.set_u8(xrpl_codec::sf::TRANSACTION_RESULT, 0).unwrap();
            let meta_bytes = xrpl_codec::serialize(&meta).unwrap();

            let mut payload = Vec::new();
            xrpl_codec::write_vl(&tx_bytes, &mut payload).unwrap();
            xrpl_codec::write_vl(&meta_bytes, &mut payload).unwrap();
            let mut key = [0u8; 32];
            key[0..4].copy_from_slice(&i.to_be_bytes());
            tx_map.insert(key, payload).unwrap();
        }
        handle
            .recent_tx_cache
            .insert_if_absent(lgr_hash, header, tx_map);

        // 1. Cached expansion must run off-loop via spawn_blocking without starving a sibling task.
        let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ticks_bg = Arc::clone(&ticks);
        let ticker = tokio::spawn(async move {
            for _ in 0..5 {
                tokio::time::sleep(Duration::from_millis(2)).await;
                ticks_bg.fetch_add(1, Ordering::Relaxed);
            }
        });
        let expanded = handle
            .call_rpc(
                "ledger",
                json!({
                    "ledger_index": "validated",
                    "transactions": true,
                    "expand": true
                }),
            )
            .await
            .unwrap();
        ticker.await.unwrap();
        assert_eq!(
            expanded["ledger"]["transactions"].as_array().map(Vec::len),
            Some(500)
        );
        assert!(ticks.load(Ordering::Relaxed) >= 1);

        // 2. Exhausting ledger_expand_sem must reject transactions=true with tooBusy,
        //    while header-only ledger requests still succeed inline.
        let mut held_permits = Vec::new();
        for _ in 0..MAX_CONCURRENT_LEDGER_TX_EXPANDS {
            held_permits.push(handle.ledger_expand_sem.try_acquire().unwrap());
        }
        let err = handle
            .call_rpc(
                "ledger",
                json!({
                    "ledger_index": "validated",
                    "transactions": true,
                    "expand": true
                }),
            )
            .await
            .expect_err("saturated ledger_expand_sem must return tooBusy");
        assert_eq!(err.error, "tooBusy");

        let hdr_only = handle
            .call_rpc("ledger", json!({ "ledger_index": "validated" }))
            .await
            .expect("header-only ledger request must remain inline and unblocked");
        assert_eq!(hdr_only["validated"], true);

        drop(held_permits);
        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn validated_tx_broadcast_enforces_byte_budget_and_emits_gap() {
        let mainnet = WsBroadcastChannels::new_for_mode(false);
        assert_eq!(
            mainnet.validated_tx_max_bytes,
            MAINNET_VALIDATED_TX_BROADCAST_MAX_BYTES
        );
        let subsec = WsBroadcastChannels::new_for_mode(true);
        assert_eq!(
            subsec.validated_tx_max_bytes,
            SUBSECOND_VALIDATED_TX_BROADCAST_MAX_BYTES
        );

        for is_subsecond in [false, true] {
            let mut ws = WsBroadcastChannels::new_for_mode(is_subsecond);
            ws.validated_tx_max_bytes = 200 * 1024;
            let mut sub = ws.validated_tx_tx.subscribe();
            let accounts: Arc<[xrpl_crypto::AccountId]> = Arc::from([]);
            let books: Arc<[(xrpl_codec::Issue, xrpl_codec::Issue)]> = Arc::from([]);

            let mut published = 0usize;
            let mut hit_gap = false;
            for _ in 0..20 {
                let payload = "x".repeat(40 * 1024);
                let ok = ws.send_validated_tx_budgeted(
                    payload,
                    Arc::clone(&accounts),
                    Arc::clone(&books),
                );
                assert!(
                    ws.validated_tx_retained_bytes.load(Ordering::Acquire)
                        <= ws.validated_tx_max_bytes,
                    "retained bytes must never exceed validated_tx_max_bytes"
                );
                if ok {
                    published += 1;
                } else {
                    hit_gap = true;
                    break;
                }
            }
            assert!(published >= 1);
            assert!(
                hit_gap,
                "exceeding byte budget must return false and emit Gap"
            );

            let mut seen_events = 0usize;
            let mut seen_gap = false;
            while let Ok(item) = sub.try_recv() {
                match item {
                    ValidatedTxStreamItem::Event { .. } => seen_events += 1,
                    ValidatedTxStreamItem::Gap => seen_gap = true,
                }
            }
            assert_eq!(seen_events, published);
            assert!(seen_gap);

            // Dropping the channel + subscriber drops all ring-buffered items, returning bytes to 0.
            let retained_counter = Arc::clone(&ws.validated_tx_retained_bytes);
            drop(sub);
            drop(ws);
            assert_eq!(retained_counter.load(Ordering::Acquire), 0);
        }
    }

    #[test]
    fn validated_tx_proactive_eviction_isolates_stalled_subscriber_without_gap() {
        let mut ws = WsBroadcastChannels::new_for_mode(false);
        ws.validated_tx_max_bytes = 200 * 1024;
        let accounts: Arc<[xrpl_crypto::AccountId]> = Arc::from([]);
        let books: Arc<[(xrpl_codec::Issue, xrpl_codec::Issue)]> = Arc::from([]);

        let stalled_rx = ws.validated_tx_tx.subscribe();
        let (stalled_pos, stalled_evict_rx) = ws.subscribe_validated_tx_evict();

        let mut healthy_rx = ws.validated_tx_tx.subscribe();
        let (mut healthy_pos, healthy_evict_rx) = ws.subscribe_validated_tx_evict();

        // Publish 5 x 20 KiB = 100 KiB (50% of 200 KiB budget).
        // Healthy subscriber drains every event; stalled subscriber reads nothing.
        for _ in 0..5 {
            let ok = ws.send_validated_tx_budgeted(
                "x".repeat(20 * 1024),
                Arc::clone(&accounts),
                Arc::clone(&books),
            );
            assert!(ok, "publish below budget must succeed without Gap");
            match healthy_rx.try_recv().expect("healthy must receive event") {
                ValidatedTxStreamItem::Event { json, .. } => {
                    healthy_pos = healthy_pos.max(json.end_pos());
                }
                ValidatedTxStreamItem::Gap => {
                    panic!("healthy subscriber must never see Gap");
                }
            }
            let evict_before = *healthy_evict_rx.borrow();
            assert!(
                healthy_pos >= evict_before,
                "healthy consumed_pos ({healthy_pos}) must stay >= evict_before ({evict_before})"
            );
        }

        // Retained bytes reached 50% (100 KiB), so evict_before must advance to
        // end_pos - max_bytes/4 = 50 KiB > stalled_pos (0).
        let evict_before = *stalled_evict_rx.borrow();
        assert_eq!(evict_before, 50 * 1024);
        assert!(
            stalled_pos < evict_before,
            "stalled subscriber ({stalled_pos}) must be below evict_before ({evict_before})"
        );
        assert!(
            healthy_pos >= evict_before,
            "healthy subscriber ({healthy_pos}) must remain >= evict_before ({evict_before})"
        );

        // Evicting (dropping) the stalled subscriber immediately frees its retained ring bytes.
        drop(stalled_rx);
        drop(stalled_evict_rx);
        assert_eq!(ws.validated_tx_retained_bytes.load(Ordering::Acquire), 0);

        // Continuing to publish well beyond the original 200 KiB budget never trips Gap
        // for the healthy subscriber.
        for _ in 0..10 {
            let ok = ws.send_validated_tx_budgeted(
                "y".repeat(20 * 1024),
                Arc::clone(&accounts),
                Arc::clone(&books),
            );
            assert!(ok, "healthy-only publishing must never trip Gap");
            match healthy_rx.try_recv().expect("healthy must receive event") {
                ValidatedTxStreamItem::Event { json, .. } => {
                    healthy_pos = healthy_pos.max(json.end_pos());
                }
                ValidatedTxStreamItem::Gap => {
                    panic!("healthy subscriber must never see Gap after stalled eviction");
                }
            }
            let evict_before = *healthy_evict_rx.borrow();
            assert!(healthy_pos >= evict_before);
        }
    }
}

/// Returns `true` only when `account_tx`'s effective `[start, end]` range is guaranteed to
/// start at or above `min_recent`, so serving from `tip.recent_validated` cannot silently
/// truncate older local validated history.
fn account_tx_in_recent_window(params: &Value, min_recent: u32, validated_seq: u32) -> bool {
    let parse_opt = |field: &str| -> Result<Option<u32>, ()> {
        match params.get(field) {
            None => Ok(None),
            Some(v) => match v.as_i64() {
                Some(-1) => Ok(None),
                Some(n) if n > 0 && n <= i64::from(u32::MAX) => Ok(Some(n as u32)),
                _ => Err(()),
            },
        }
    };
    let (Ok(min_opt), Ok(max_opt)) = (parse_opt("ledger_index_min"), parse_opt("ledger_index_max"))
    else {
        return false;
    };
    let max_ok = match max_opt {
        None => true,
        Some(end) => end >= min_recent,
    };
    if !max_ok {
        return false;
    }
    match min_opt {
        Some(start) => start >= min_recent,
        None => match max_opt {
            None => true,
            Some(end) => end >= validated_seq || end.saturating_sub(1023) >= min_recent,
        },
    }
}

#[cfg(test)]
mod proposed_budget_tests {
    use super::*;

    #[test]
    fn proposed_tx_broadcast_enforces_byte_budget_and_reclaims_on_drop() {
        let mut channels = WsBroadcastChannels::new_for_mode(true);
        channels.proposed_tx_max_bytes = 256;
        let (stalled_pos, evict_rx) = channels.subscribe_proposed_tx_evict();
        let mut rx = channels.proposed_tx_tx.subscribe();

        let accts: Arc<[xrpl_crypto::AccountId]> = Arc::from([xrpl_crypto::AccountId::ZERO]);
        assert!(channels.send_proposed_tx_budgeted("x".repeat(160), Arc::clone(&accts)));
        assert!(
            !channels.send_proposed_tx_budgeted("y".repeat(160), Arc::clone(&accts)),
            "exceeding proposed_tx_max_bytes must shed best-effort proposed tx"
        );
        assert!(
            *evict_rx.borrow() > stalled_pos,
            "crossing half the proposed-tx budget must advance eviction watermark past stalled reader"
        );
        assert!(channels.proposed_tx_retained_bytes.load(Ordering::Acquire) <= 256);

        let ev = rx.try_recv().unwrap();
        assert!(ev.json.end_pos() > stalled_pos);
        drop(ev);
        drop(rx);
        drop(channels.proposed_tx_tx);
        assert_eq!(
            channels.proposed_tx_retained_bytes.load(Ordering::Acquire),
            0
        );
    }

    #[tokio::test]
    async fn blocking_fastpath_sem_rejects_too_busy_when_saturated() {
        let dir = std::env::temp_dir().join(format!(
            "xrpl_handle_fastpath_sem_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = crate::config::ValidatorConfig::default_for_standalone();
        cfg.node_db.path = Some(dir.clone());
        cfg.resolved_node_db_path = dir.clone();
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.rpc_addr = None;

        let running = crate::ValidatorNode::start(cfg).await.unwrap();
        let handle = running.handle();

        // Saturate rpc_blocking_fastpath_sem.
        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT_RPC_BLOCKING_FASTPATHS {
            held.push(handle.rpc_blocking_fastpath_sem.try_acquire().unwrap());
        }
        assert!(handle.rpc_blocking_fastpath_sem.try_acquire().is_err());

        let tx_hash_hex = "0".repeat(64);
        let cases = [
            (
                "ledger_data",
                json!({ "ledger_index": "validated", "limit": 1 }),
            ),
            (
                "book_offers",
                json!({
                    "ledger_index": "validated",
                    "taker_gets": { "currency": "XRP" },
                    "taker_pays": {
                        "currency": "USD",
                        "issuer": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
                    }
                }),
            ),
            ("book_changes", json!({ "ledger_index": "validated" })),
            (
                "transaction_entry",
                json!({ "ledger_index": "validated", "tx_hash": tx_hash_hex }),
            ),
        ];

        for (method, params) in &cases {
            let err = handle
                .call_rpc(method, params.clone())
                .await
                .expect_err("saturated rpc_blocking_fastpath_sem must reject with tooBusy");
            assert_eq!(
                err.error, "tooBusy",
                "{method} must fail immediately with tooBusy when blocking fastpath sem is saturated"
            );
        }

        // Release all permits: requests must proceed past the semaphore (not tooBusy).
        drop(held);
        for (method, params) in &cases {
            let res = handle.call_rpc(method, params.clone()).await;
            if let Err(err) = res {
                assert_ne!(
                    err.error, "tooBusy",
                    "{method} must not return tooBusy after permits are released"
                );
            }
        }

        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
