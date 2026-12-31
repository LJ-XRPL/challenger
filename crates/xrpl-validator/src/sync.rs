//! Overlay `TMGetLedger` / `TMLedgerData` server, `TxSet` acquisition,
//! active ledger catchup, ancestor backfill, and `WrongLedger` fork recovery.

mod coordinator;
mod peer_model;

use std::collections::{HashMap, HashSet, VecDeque};

use tracing::{debug, info, warn};
use xrpl_consensus::TxSet;
use xrpl_crypto::Hash256;
use xrpl_nodestore::{load_ledger, NodeStore};
use xrpl_overlay::handshake::ProtocolVersion;
use xrpl_overlay::messages::{TMLedgerData, TMLedgerInfoType, TMLedgerType, TMReplyError};
use xrpl_overlay::{OverlayHandle, PeerId, TMGetLedger};
use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind};

pub(crate) use self::coordinator::{detect_total_ram_gib, FetchEvent, FinishedFetch};
use self::coordinator::{
    AskBatch, BeginFetch, Command, FetchHandle, FetchOptions, MapKind, ReplyJob,
};
use self::peer_model::{PeerContext, PeerDecisionModel};
use crate::error::ValidatorError;
use crate::ledger_store::LedgerManager;
use crate::telemetry::SyncTelemetry;

const SYNC_RETRY_INTERVAL_MS: u64 = 600;
/// Tail-latency hedge delay for unanswered `LiBase` header requests: ask a second
/// healthy peer after 200ms without expiring the first slot until `SYNC_RETRY_INTERVAL_MS`.
const SYNC_BASE_HEDGE_MS: u64 = 200;
/// Default tail-latency hedge delay for unanswered `LiAsNode`/`LiTxNode` batches:
/// hedge to an idle healthy peer after 350ms (tightened down to 250ms for fast peers)
/// so a single slow peer never drags ledger acquisition to the 2.5s hard stall timeout.
const SYNC_NODE_HEDGE_MS: u64 = 350;
/// Tail-latency hedge interval for live consensus candidate `TxSet`s:
/// hedge initial small-frontier fetches across the 2 lowest-RTT eligible peers
/// (preferring `TMHaveSet` announcers, then proposal-hinted peers, then lowest-RTT
/// converged active peers), and hedge again every 100ms if no progress arrives
/// (or immediately on `TMReplyError`).
const TX_SET_HEDGE_INTERVAL_MS: u64 = 100;
/// Maximum number of peers queried in parallel when a large candidate `TxSet` has many missing nodes.
const TX_SET_MAX_PARALLEL_PEERS: usize = 3;
/// Bounded cap on tracked in-flight `TMGetLedger(LiTsCandidate)` cookies per pending `TxSet`.
const MAX_TX_SET_IN_FLIGHT_REQUESTS: usize = 32;
const SYNC_MAX_MISSING_BATCH: usize = 128;
const SYNC_MAX_ATTEMPTS: u32 = 32;
const MAX_PENDING_SYNCS: usize = 64;
/// Maximum total serialized transaction bytes permitted in a single acquired candidate `TxSet`
/// (68 MiB). Exceeds the 350ms Alphanet 64 MiB open-ledger ceiling with headroom for pseudo-txs
/// while preventing a single Byzantine UNL validator from exhausting memory.
pub(crate) const MAX_CANDIDATE_TX_SET_BYTES: usize = 68 * 1024 * 1024;
/// Maximum number of transactions permitted in a single acquired candidate `TxSet` (33,792 =
/// 32,768 Alphanet max open txs + 1,024 headroom for pseudo-txs/disputes).
pub(crate) const MAX_CANDIDATE_TX_SET_TXNS: usize = 33_792;
/// Maximum number of rejected oversized candidate `TxSet` hashes remembered to prevent
/// repeated 64 MiB re-download loops for the same malicious hash.
const MAX_REJECTED_OVERSIZED_TX_SETS: usize = 256;

/// Applies a `TMLedgerData` reply to a syncing candidate `TxSet` `SHAMap` while incrementally
/// tracking newly inserted leaf count and serialized transaction byte total, avoiding an
/// `O(N)` full-map rescan on every reply packet.
fn apply_tx_set_reply_incremental(
    ldata: &TMLedgerData,
    map: &mut SHAMap,
    leaf_count: &mut usize,
    leaf_bytes: &mut usize,
) -> Result<usize, xrpl_overlay::OverlayError> {
    let mut resolved = Vec::with_capacity(ldata.nodes.len());
    for node in &ldata.nodes {
        let id = node.resolve_node_id()?.ok_or_else(|| {
            xrpl_overlay::OverlayError::InvalidRequest(
                "SHAMap node missing nodeid/id/depth reference".to_owned(),
            )
        })?;
        resolved.push((id, node.nodedata.as_slice()));
    }
    resolved.sort_by_key(|(id, _)| id.depth());
    let mut applied = 0usize;
    for (id, data) in resolved {
        if id.is_root() {
            if map.is_empty() && map.add_root_node_wire(data).is_ok() {
                applied += 1;
            }
            continue;
        }
        let was_unloaded = matches!(
            map.slot_at(id.depth(), id.node_id()),
            Ok(xrpl_shamap::SHAMapSlotView::Unloaded { .. })
        );
        if !was_unloaded {
            continue;
        }
        if map.add_known_node_wire(&id, data).is_ok() {
            applied += 1;
            if data.last().copied() == Some(xrpl_shamap::WIRE_TYPE_TRANSACTION) {
                *leaf_count = leaf_count.saturating_add(1);
                *leaf_bytes = leaf_bytes.saturating_add(data.len().saturating_sub(1));
                if *leaf_count > MAX_CANDIDATE_TX_SET_TXNS
                    || *leaf_bytes > MAX_CANDIDATE_TX_SET_BYTES
                {
                    break;
                }
            }
        }
    }
    Ok(applied)
}
/// How long a node request may sit unanswered before its ids can be asked again.
/// Under Bonneville `ExternalBase`, applying a reply takes <2ms, so 2.5s avoids
/// re-asking in-flight work while cutting worst-case peer-stall recovery by 3.2x.
const SYNC_FETCH_STALL_MS: u64 = 2_500;
/// If an `Active` ledger applies zero nodes for this long while a newer live `HeaderOnly`
/// ledger is waiting, abort the stalled acquisition and jump straight to the live tip.
const ACTIVE_STALL_PREEMPT_MS: u64 = 5_000;
/// Hard ceiling on zero-progress time for any `Active` ledger so an orphaned/dead hash
/// can never pin the single resident slot indefinitely.
const ACTIVE_HARD_STALL_MS: u64 = 20_000;
/// Ledger-age threshold (just under `rippled`'s default `online_delete = 256`) past which
/// non-archive peers begin returning `ReNoLedger` for an active fresh-sync target.
const PRUNED_TARGET_AGE_LEDGERS: u32 = 240;
/// Only roll over a pruned active target early if fewer than this many nodes have been applied,
/// so a near-complete fresh Mainnet sync is never discarded mid-flight.
const PRUNED_PREEMPT_MAX_NODES: u64 = 2_000_000;
/// Require at least this many distinct peers to report `ReNoLedger` before rolling over.
const PRUNED_PREEMPT_MIN_PEERS: usize = 4;
/// Stalled peers automatically recover into the active pool after 15s.
const STALLED_PEER_DECAY_MS: u64 = 15_000;
/// Default `query_depth` for wide node batches (stays under the peer's 8,192-node cap).
const SYNC_FETCH_DEPTH: u32 = 1;
/// Interval for periodic `INFO` sync progress logs while an `Active` ledger is downloading.
const SYNC_PROGRESS_LOG_INTERVAL_MS: u64 = 5_000;
/// At most one ledger holds trees (active in coordinator or awaiting storage).
/// All other pending ledgers are hashes or verified headers only.
const MAX_RESIDENT_SYNC_TREES: usize = 1;

/// Picks `query_depth` for delta state sync (`has_state_base = true`): keeps `0` on
/// wide batches to avoid descendant amplification, but descends 1–2 extra levels on
/// small batches (`<= 16` / `<= 4` node IDs) so 1–5 ledger catch-ups over high-RTT
/// links finish in 2–3 RTTs instead of 6–8 RTTs.
const fn delta_fetch_depth(batch_len: usize) -> u32 {
    if batch_len <= 4 {
        2
    } else if batch_len <= 16 {
        1
    } else {
        0
    }
}

/// Picks `query_depth` so small/shallow and 128-id batches descend multiple tree
/// levels per RTT while staying safely under a rippled peer's 8,192-node reply cap.
const fn adaptive_fetch_depth(batch_len: usize) -> u32 {
    if batch_len <= 16 {
        3
    } else if batch_len <= 128 {
        2
    } else {
        SYNC_FETCH_DEPTH
    }
}

/// Result of preparing a `TMGetLedger` reply on the validator event loop.
pub enum GetLedgerReply {
    /// Reply is ready immediately (RAM hit, header-only `LiBase`, or error).
    Ready(TMLedgerData),
    /// The ledger exists in `NodeStore` (header verified) but is not resident in RAM.
    /// Serve it off the main event loop via [`serve_get_ledger_from_store`].
    Offload {
        hash: Hash256,
        seq: u32,
        use_v2_3: bool,
    },
    /// Serve a resident RAM `LedgerSnapshot` on a blocking worker thread so large
    /// `TMGetLedger` SHAMap walks and wire serialization never stall `overlay_bulk`.
    OffloadSnapshot {
        snap: Box<xrpl_nodestore::LedgerSnapshot>,
        use_v2_3: bool,
    },
    /// Serve a resident `SHAMap` (`LiTsCandidate` or `LiTxNode`) on a blocking worker
    /// thread so large tree traversals never stall the consensus event loop.
    OffloadMap {
        hash: Hash256,
        seq: u32,
        map: Box<SHAMap>,
        use_v2_3: bool,
    },
    /// Serve `LiAsNode` lookups directly from Bonneville `FlatState` on a blocking worker
    /// thread so `Mutex<FlatState>` contention and log `pread`s never stall `overlay_bulk`.
    OffloadFlat {
        hash: Hash256,
        header: Box<LedgerHeader>,
        node_ids: Vec<xrpl_shamap::SHAMapNodeID>,
        use_v2_3: bool,
    },
}

/// Builds a `TMLedgerData` reply for `LiAsNode` lookups directly from Bonneville `FlatState`.
/// Intended to run on a background blocking thread so `TMGetLedger` never stalls `overlay_bulk`.
pub fn serve_get_ledger_from_flat(
    flat: &std::sync::Mutex<xrpl_bonneville::FlatState>,
    hash: Hash256,
    header: &LedgerHeader,
    node_ids: &[xrpl_shamap::SHAMapNodeID],
    cookie: Option<u32>,
    use_v2_3: bool,
) -> TMLedgerData {
    // Cap per-request node lookups to 256 (matching rippled) and release the FlatState
    // mutex every 16 nodes so untrusted P2P peers cannot starve consensus ledger commits.
    const MAX_FLAT_REPLY_NODES: usize = 256;
    const FLAT_LOCK_CHUNK: usize = 16;
    let capped = &node_ids[..node_ids.len().min(MAX_FLAT_REPLY_NODES)];
    let mut nodes = Vec::with_capacity(capped.len());
    for chunk in capped.chunks(FLAT_LOCK_CHUNK) {
        let Ok(guard) = flat.lock() else {
            return empty_ledger_reply(
                hash,
                header.ledger_seq,
                TMLedgerInfoType::LiAsNode,
                cookie,
                TMReplyError::ReNoLedger,
            );
        };
        if guard.root_at(header.ledger_seq) != Some(header.account_hash) {
            return empty_ledger_reply(
                hash,
                header.ledger_seq,
                TMLedgerInfoType::LiAsNode,
                cookie,
                TMReplyError::ReNoLedger,
            );
        }
        for nid in chunk {
            let raw = nid.to_bytes();
            let mut path = [0u8; 32];
            path.copy_from_slice(&raw[..32]);
            let b_id = xrpl_bonneville::NodeId {
                depth: raw[32],
                path,
            };
            if let Ok(Some(nodedata)) = guard.node_by_id(header.ledger_seq, &b_id) {
                nodes.push(xrpl_overlay::TMLedgerNode::from_shamap_node(
                    nid, nodedata, use_v2_3,
                ));
            }
        }
    }
    TMLedgerData {
        ledger_hash: hash,
        ledger_seq: header.ledger_seq,
        info_type: TMLedgerInfoType::LiAsNode,
        error: nodes.is_empty().then_some(TMReplyError::ReNoNode),
        nodes,
        request_cookie: cookie,
    }
}

/// Builds a `TMLedgerData` reply for a non-resident ledger by loading it from `store`.
/// Intended to run on a background blocking thread so `TMGetLedger` never stalls consensus.
#[inline]
fn empty_ledger_reply(
    ledger_hash: Hash256,
    ledger_seq: u32,
    info_type: TMLedgerInfoType,
    request_cookie: Option<u32>,
    error: TMReplyError,
) -> TMLedgerData {
    TMLedgerData {
        ledger_hash,
        ledger_seq,
        info_type,
        nodes: Vec::new(),
        request_cookie,
        error: Some(error),
    }
}

pub fn serve_get_ledger_from_store(
    store: &dyn NodeStore,
    hash: Hash256,
    req: &TMGetLedger,
    use_v2_3: bool,
) -> TMLedgerData {
    let cookie = req.request_cookie.map(|c| c as u32);
    let fallback_seq = req.ledger_seq.unwrap_or(0);
    let Ok(Some(snap)) = load_ledger(store, &hash.0) else {
        return empty_ledger_reply(
            hash,
            fallback_seq,
            req.itype,
            cookie,
            TMReplyError::ReNoLedger,
        );
    };
    reply_from_snapshot(&snap, req, use_v2_3)
}

pub fn reply_from_snapshot(
    snap: &xrpl_nodestore::LedgerSnapshot,
    req: &TMGetLedger,
    use_v2_3: bool,
) -> TMLedgerData {
    let cookie = req.request_cookie.map(|c| c as u32);
    let hash = snap.header.hash256();
    let seq = snap.header.ledger_seq;

    match req.itype {
        TMLedgerInfoType::LiBase => match TMLedgerData::from_ledger_base(
            &snap.header,
            Some(&snap.state_map),
            Some(&snap.tx_map),
            cookie,
        ) {
            Ok(data) => data,
            Err(_) => empty_ledger_reply(
                hash,
                seq,
                TMLedgerInfoType::LiBase,
                cookie,
                TMReplyError::ReNoLedger,
            ),
        },
        TMLedgerInfoType::LiAsNode | TMLedgerInfoType::LiTxNode => {
            let Ok(node_ids) = req.parsed_node_ids() else {
                return empty_ledger_reply(
                    hash,
                    seq,
                    req.itype,
                    cookie,
                    TMReplyError::ReBadRequest,
                );
            };
            let map = if req.itype == TMLedgerInfoType::LiAsNode {
                &snap.state_map
            } else {
                &snap.tx_map
            };
            let depth = req.query_depth.unwrap_or(0);
            match TMLedgerData::from_shamap_nodes(
                hash, seq, req.itype, map, &node_ids, depth, use_v2_3,
            ) {
                Ok(data) => data.with_request_cookie(cookie),
                Err(_) => empty_ledger_reply(hash, seq, req.itype, cookie, TMReplyError::ReNoNode),
            }
        }
        TMLedgerInfoType::LiTsCandidate => {
            empty_ledger_reply(hash, seq, req.itype, cookie, TMReplyError::ReNoNode)
        }
    }
}

/// Completion event produced by [`SyncEngine::handle_ledger_data`].
#[derive(Debug, Clone)]
pub enum CompletedSync {
    /// A full closed ledger (`LedgerHeader` + `State` + `TransactionWithMeta`) completed syncing.
    Ledger(LedgerHeader),
    /// A candidate transaction set (`TxSet`) completed syncing.
    TxSet(TxSet),
}

#[derive(Debug)]
enum LedgerSyncStage {
    /// Waiting for a verified `LiBase` header reply. No trees.
    AwaitingBase,
    /// Verified header only. No trees. Promoted when the single resident slot frees.
    HeaderOnly { header: Box<LedgerHeader> },
    /// The one resident acquisition owned by the off-loop coordinator.
    Active {
        acq: u64,
        header: Box<LedgerHeader>,
        queued_batches: VecDeque<AskBatch>,
        started_ms: u64,
        /// Wall-clock timestamp of the most recent reply that applied `> 0` nodes (or `started_ms`).
        last_progress_ms: u64,
        /// Total nodes applied to this acquisition so far (used to avoid discarding
        /// near-complete fresh syncs when peers begin pruning an older target ledger).
        nodes_applied: u64,
        /// `true` when syncing a delta against a resident or Bonneville `ExternalBase`
        /// state tree; uses `query_depth = 0` for `LiAsNode` so unchanged subtrees are
        /// pruned at every level instead of pulling 4,096x descendant amplification.
        has_state_base: bool,
    },
    /// Coordinator verified both complete trees; awaiting persistence before releasing the slot.
    AwaitingStorage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerSlotState {
    /// Request sent on the wire; awaiting the peer's reply.
    Sent,
    /// Reply handed to the off-loop coordinator; waiting for all touched shards to ack.
    Applying,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerSlotKind {
    Base,
    Nodes { acq: u64, batch: u64, map: MapKind },
}

impl PeerSlotKind {
    const fn matches_info_type(self, info_type: TMLedgerInfoType) -> bool {
        matches!(
            (self, info_type),
            (Self::Base, TMLedgerInfoType::LiBase)
                | (
                    Self::Nodes {
                        map: MapKind::State,
                        ..
                    },
                    TMLedgerInfoType::LiAsNode
                )
                | (
                    Self::Nodes {
                        map: MapKind::Tx,
                        ..
                    },
                    TMLedgerInfoType::LiTxNode
                )
        )
    }

    const fn stall_ms(self) -> u64 {
        match self {
            Self::Base => SYNC_RETRY_INTERVAL_MS,
            Self::Nodes { .. } => SYNC_FETCH_STALL_MS,
        }
    }
}

#[derive(Debug, Clone)]
struct PeerSlot {
    request: u32,
    hash: Hash256,
    kind: PeerSlotKind,
    sent_ms: u64,
    state: PeerSlotState,
}

#[derive(Debug)]
struct PendingLedgerSync {
    ledger_seq: Option<u32>,
    stage: LedgerSyncStage,
    last_request_ms: u64,
    attempts: u32,
    /// Historical ancestor backfill yields priority to live consensus acquisitions.
    is_backfill: bool,
}

#[derive(Debug, Clone, Copy)]
struct TxSetInFlight {
    peer: PeerId,
    sent_ms: u64,
    frontier_gen: u64,
}

#[derive(Debug)]
struct PendingTxSetSync {
    map: SHAMap,
    leaf_count: usize,
    leaf_bytes: usize,
    last_request_ms: u64,
    attempts: u32,
    /// Monotonic frontier generation; incremented whenever a reply applies or grafts nodes
    /// so late duplicate hedged replies for an older frontier are cleanly deduplicated.
    frontier_gen: u64,
    /// Peers that explicitly announced `TMHaveSet(TsHave)` for this `TxSet`, queried first.
    have_peers: Vec<PeerId>,
    /// Peers that announced this `TxSet` via `TMProposeSet`, queried next.
    hint_peers: Vec<PeerId>,
    /// Peers already queried for the current frontier of missing nodes.
    asked_peers: HashSet<PeerId>,
    /// Peers that replied with an error (`ReNoLedger`/`ReNoNode`) or 0 useful nodes.
    failed_peers: HashSet<PeerId>,
    /// In-flight requests keyed by `request_cookie`, used to measure RTT and deduplicate
    /// late hedged replies without penalizing healthy peers or dropping newer-round replies.
    in_flight_requests: HashMap<u32, TxSetInFlight>,
}

/// Coordinates inbound `TMGetLedger` serving and outbound `TxSet` / `LedgerSnapshot` syncing.
#[derive(Debug)]
pub struct SyncEngine {
    next_cookie: u32,
    next_acq: u64,
    next_peer_cursor: usize,
    fetch: FetchHandle,
    pending_ledgers: HashMap<Hash256, PendingLedgerSync>,
    pending_tx_sets: HashMap<Hash256, PendingTxSetSync>,
    /// Bounded FIFO set of candidate `TxSet` hashes rejected for exceeding
    /// `MAX_CANDIDATE_TX_SET_TXNS` or `MAX_CANDIDATE_TX_SET_BYTES`, so repeated
    /// proposals for the same oversized hash are skipped immediately.
    rejected_oversized_tx_sets: HashSet<Hash256>,
    rejected_oversized_tx_sets_order: VecDeque<Hash256>,
    /// Peers that announced `TMHaveSet(TsHave)` for a `TxSet` hash (even before acquisition starts).
    have_set_peers: HashMap<Hash256, Vec<PeerId>>,
    /// Global per-peer in-flight slot for bulk `LiAsNode` / `LiTxNode` requests.
    peer_slots: HashMap<PeerId, PeerSlot>,
    /// Dedicated fast-lane per-peer slot for tiny `LiBase` header requests so live
    /// consensus headers are never starved behind bulk state-node fetches.
    base_slots: HashMap<PeerId, PeerSlot>,
    /// Wire node IDs for currently in-flight `(acq, batch)` asks, retained so slow
    /// slots can be hedged to an idle healthy peer without a coordinator round-trip.
    in_flight_batch_ids: HashMap<(u64, u64), Vec<[u8; 33]>>,
    /// `(acq, batch)` keys that have already been hedged once (bounds replication to 2x).
    hedged_batches: HashSet<(u64, u64)>,
    /// Peers whose last request timed out or errored (`peer_id -> stalled_at_ms`),
    /// deprioritized until they answer or `STALLED_PEER_DECAY_MS` elapses.
    stalled_peers: HashMap<PeerId, u64>,
    /// Peers that explicitly returned `TMReplyError::ReNoLedger` for an active acquisition
    /// (`acq -> peers`), excluded from further node asks/hedges for that `acq` while any
    /// peer that still retains the ledger (e.g. archive/history peers) is available.
    no_ledger_peers: HashMap<u64, HashSet<PeerId>>,
    /// Per-peer EWMA reply latency in milliseconds; fastest peers get batches first.
    peer_rtt_ms: HashMap<PeerId, u64>,
    /// Online contextual-bandit peer decision model (scores peers & adapts slot timeouts).
    peer_model: PeerDecisionModel,
    peer_versions: HashMap<PeerId, ProtocolVersion>,
    peer_ledger_seqs: HashMap<PeerId, u32>,
    sent_get_ledger_count: u64,
    peer_slot_timeouts_total: u64,
    stale_replies_ignored_total: u64,
    stale_acks_ignored_total: u64,
    nodes_applied_total: u64,
    nodes_unused_total: u64,
    last_ledger_acquire_ms: u64,
    last_progress_log_ms: u64,
    last_progress_log_nodes: u64,
}

impl Default for SyncEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncEngine {
    /// Creates an empty [`SyncEngine`] with its off-loop fetch coordinator running.
    #[must_use]
    pub fn new() -> Self {
        Self::with_fetch_options(&FetchOptions::default())
    }

    #[must_use]
    pub(crate) fn with_fetch_options(options: &FetchOptions) -> Self {
        Self {
            next_cookie: 1,
            next_acq: 1,
            next_peer_cursor: 0,
            fetch: FetchHandle::start(options),
            pending_ledgers: HashMap::new(),
            pending_tx_sets: HashMap::new(),
            rejected_oversized_tx_sets: HashSet::new(),
            rejected_oversized_tx_sets_order: VecDeque::new(),
            have_set_peers: HashMap::new(),
            peer_slots: HashMap::new(),
            base_slots: HashMap::new(),
            in_flight_batch_ids: HashMap::new(),
            hedged_batches: HashSet::new(),
            stalled_peers: HashMap::new(),
            no_ledger_peers: HashMap::new(),
            peer_rtt_ms: HashMap::new(),
            peer_model: PeerDecisionModel::new(),
            peer_versions: HashMap::new(),
            peer_ledger_seqs: HashMap::new(),
            sent_get_ledger_count: 0,
            peer_slot_timeouts_total: 0,
            stale_replies_ignored_total: 0,
            stale_acks_ignored_total: 0,
            nodes_applied_total: 0,
            nodes_unused_total: 0,
            last_ledger_acquire_ms: 0,
            last_progress_log_ms: 0,
            last_progress_log_nodes: 0,
        }
    }

    /// Returns `(pending_ledgers_count, pending_tx_sets_count)`.
    #[must_use]
    pub fn pending_counts(&self) -> (usize, usize) {
        (self.pending_ledgers.len(), self.pending_tx_sets.len())
    }

    /// Returns a full snapshot of sync pipeline telemetry.
    #[must_use]
    pub fn telemetry(&self) -> SyncTelemetry {
        let mut awaiting_base_count = 0usize;
        let mut header_only_count = 0usize;
        let mut awaiting_storage_count = 0usize;
        let mut resident_trees_count = 0usize;
        for entry in self.pending_ledgers.values() {
            match entry.stage {
                LedgerSyncStage::AwaitingBase => awaiting_base_count += 1,
                LedgerSyncStage::HeaderOnly { .. } => header_only_count += 1,
                LedgerSyncStage::Active { .. } => resident_trees_count += 1,
                LedgerSyncStage::AwaitingStorage => {
                    awaiting_storage_count += 1;
                    resident_trees_count += 1;
                }
            }
        }
        let mut peer_slots_sent = 0usize;
        let mut peer_slots_applying = 0usize;
        for slot in self.peer_slots.values().chain(self.base_slots.values()) {
            match slot.state {
                PeerSlotState::Sent => peer_slots_sent += 1,
                PeerSlotState::Applying => peer_slots_applying += 1,
            }
        }
        let (local_hits_total, local_neg_cache_hits_total) = self.fetch.local_lookup_stats();
        SyncTelemetry {
            pending_ledgers_count: self.pending_ledgers.len(),
            pending_tx_sets_count: self.pending_tx_sets.len(),
            awaiting_base_count,
            header_only_count,
            awaiting_storage_count,
            resident_trees_count,
            peer_slots_sent,
            peer_slots_applying,
            stalled_peers_count: self.stalled_peers.len(),
            coordinator_queue_depth: self.fetch.queued_commands(),
            peer_slot_timeouts_total: self.peer_slot_timeouts_total,
            stale_replies_ignored_total: self.stale_replies_ignored_total,
            stale_acks_ignored_total: self.stale_acks_ignored_total,
            nodes_applied_total: self.nodes_applied_total,
            nodes_unused_total: self.nodes_unused_total,
            local_hits_total,
            local_neg_cache_hits_total,
        }
    }

    /// Wall-clock milliseconds to acquire the most recent ledger.
    #[must_use]
    pub const fn last_ledger_acquire_ms(&self) -> u64 {
        self.last_ledger_acquire_ms
    }

    /// Highest ledger sequence announced by any currently connected peer (`0` if none).
    #[must_use]
    pub fn max_peer_seq(&self) -> u32 {
        self.peer_ledger_seqs.values().copied().max().unwrap_or(0)
    }

    /// Median non-zero ledger sequence announced by connected peers.
    ///
    /// Immune to isolated rogue or pre-reset peers announcing stale/bogus high sequences
    /// (e.g. pre-reset Testnet peers) that would otherwise poison `validated_tip_lag_ledgers`.
    #[must_use]
    pub fn consensus_peer_seq(&self) -> u32 {
        let mut seqs: Vec<u32> = self
            .peer_ledger_seqs
            .values()
            .copied()
            .filter(|&s| s > 0)
            .collect();
        if seqs.is_empty() {
            return 0;
        }
        seqs.sort_unstable();
        seqs[seqs.len() / 2]
    }

    /// Ledgers that currently hold state and transaction trees (active in coordinator
    /// or awaiting persistence to storage).
    #[must_use]
    pub fn resident_tree_count(&self) -> usize {
        self.pending_ledgers
            .values()
            .filter(|entry| {
                matches!(
                    entry.stage,
                    LedgerSyncStage::Active { .. } | LedgerSyncStage::AwaitingStorage
                )
            })
            .count()
    }

    /// Returns the total count of outbound `TMGetLedger` requests sent.
    #[must_use]
    pub const fn sent_get_ledger_count(&self) -> u64 {
        self.sent_get_ledger_count
    }

    /// Waits for the next event from the off-loop fetch coordinator.
    pub(crate) async fn next_fetch_event(&mut self) -> Option<FetchEvent> {
        self.fetch.next_event().await
    }

    /// Registers a newly connected peer's protocol version and announced ledger seq.
    pub fn on_peer_connected(
        &mut self,
        peer_id: PeerId,
        version: ProtocolVersion,
        ledger_seq: Option<u32>,
    ) {
        self.peer_versions.insert(peer_id, version);
        if let Some(seq) = ledger_seq {
            self.peer_ledger_seqs.insert(peer_id, seq);
        }
    }

    /// Updates a peer's announced ledger sequence (from `TMStatusChange`).
    pub fn update_peer_seq(&mut self, peer_id: PeerId, ledger_seq: u32) {
        self.peer_ledger_seqs.insert(peer_id, ledger_seq);
    }

    /// Removes peer tracking metadata on disconnect and releases any unanswered node batch.
    pub fn on_peer_disconnected(&mut self, peer_id: PeerId) {
        self.peer_versions.remove(&peer_id);
        self.peer_ledger_seqs.remove(&peer_id);
        self.stalled_peers.remove(&peer_id);
        self.peer_rtt_ms.remove(&peer_id);
        self.peer_model.remove_peer(peer_id);
        self.base_slots.remove(&peer_id);
        if let Some(slot) = self.peer_slots.remove(&peer_id) {
            if slot.state == PeerSlotState::Sent {
                if let PeerSlotKind::Nodes { acq, batch, .. } = slot.kind {
                    self.release_batch_if_unowned(acq, batch);
                }
            }
        }
        for pending in self.pending_tx_sets.values_mut() {
            pending.have_peers.retain(|&p| p != peer_id);
            pending.hint_peers.retain(|&p| p != peer_id);
            pending.asked_peers.remove(&peer_id);
            pending.failed_peers.remove(&peer_id);
            pending.in_flight_requests.retain(|_, r| r.peer != peer_id);
        }
        self.have_set_peers.retain(|_, peers| {
            peers.retain(|&p| p != peer_id);
            !peers.is_empty()
        });
    }

    fn is_peer_backed_off(&self, peer_id: PeerId, now_ms: u64) -> bool {
        self.stalled_peers.contains_key(&peer_id) || self.peer_model.is_backed_off(peer_id, now_ms)
    }

    fn has_other_slot_for_batch(&self, acq: u64, batch: u64) -> bool {
        self.peer_slots.values().any(|s| {
            matches!(
                s.kind,
                PeerSlotKind::Nodes {
                    acq: a,
                    batch: b,
                    ..
                } if a == acq && b == batch
            )
        })
    }

    fn release_batch_if_unowned(&mut self, acq: u64, batch: u64) {
        if !self.has_other_slot_for_batch(acq, batch) {
            self.in_flight_batch_ids.remove(&(acq, batch));
            self.hedged_batches.remove(&(acq, batch));
            self.fetch
                .submit_control(Command::ReleaseBatch { acq, batch });
        }
    }

    fn cancel_hedged_node_slots(&mut self, acq: u64, batch: u64, winner: PeerId, now_ms: u64) {
        let losers: Vec<(PeerId, u64)> = self
            .peer_slots
            .iter()
            .filter_map(|(&peer, slot)| {
                if peer != winner
                    && slot.state == PeerSlotState::Sent
                    && matches!(
                        slot.kind,
                        PeerSlotKind::Nodes {
                            acq: a,
                            batch: b,
                            ..
                        } if a == acq && b == batch
                    )
                {
                    Some((peer, slot.sent_ms))
                } else {
                    None
                }
            })
            .collect();
        for (peer, sent_ms) in losers {
            self.peer_slots.remove(&peer);
            self.peer_model
                .record_hedge_loss(peer, now_ms.saturating_sub(sent_ms));
        }
    }

    fn cancel_hedged_base_slots(&mut self, hash: Hash256, now_ms: u64) {
        let losers: Vec<(PeerId, u64)> = self
            .base_slots
            .iter()
            .filter_map(|(&peer, slot)| {
                (slot.state == PeerSlotState::Sent && slot.hash == hash)
                    .then_some((peer, slot.sent_ms))
            })
            .collect();
        for (peer, sent_ms) in losers {
            self.base_slots.remove(&peer);
            self.peer_model
                .record_hedge_loss(peer, now_ms.saturating_sub(sent_ms));
        }
    }

    fn alloc_cookie(&mut self) -> u32 {
        let c = self.next_cookie;
        self.next_cookie = self.next_cookie.wrapping_add(1).max(1);
        c
    }

    fn alloc_acq(&mut self) -> u64 {
        let id = self.next_acq;
        self.next_acq = self.next_acq.wrapping_add(1).max(1);
        id
    }

    fn record_peer_rtt(&mut self, peer_id: PeerId, sample_ms: u64) {
        self.peer_rtt_ms
            .entry(peer_id)
            .and_modify(|ewma| {
                // 3/4 old + 1/4 new EWMA smooths single-packet jitter while tracking fast peers.
                *ewma = ((u128::from(*ewma) * 3 + u128::from(sample_ms)) / 4) as u64;
            })
            .or_insert(sample_ms);
    }

    /// Returns the best available RTT estimate for `peer` in milliseconds:
    /// EWMA of real sync replies if measured, otherwise `TMPing` latency, otherwise 120 ms.
    fn effective_peer_rtt_ms(&self, peer: &xrpl_overlay::PeerInfo) -> u64 {
        self.peer_rtt_ms
            .get(&peer.id)
            .copied()
            .or_else(|| {
                peer.latency
                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            })
            .unwrap_or(120)
    }

    /// Dispatches any pending active asks or base header requests right after a peer connects.
    pub async fn on_peer_ready(&mut self, now_ms: u64, overlay: &OverlayHandle) {
        self.dispatch_active_asks(now_ms, overlay).await;
        let base_hash = self
            .pending_ledgers
            .iter()
            .filter_map(|(&h, p)| {
                matches!(p.stage, LedgerSyncStage::AwaitingBase).then_some((p.is_backfill, h))
            })
            .min_by_key(|&(is_backfill, _)| is_backfill)
            .map(|(_, h)| h);
        if let Some(hash) = base_hash {
            self.send_base_request(hash, now_ms, overlay).await;
        }
    }

    /// Builds a `TMLedgerData` reply from a resident `SHAMap` (`LiTsCandidate` or `LiTxNode`).
    pub(crate) fn reply_from_map(
        hash: Hash256,
        seq: u32,
        map: &SHAMap,
        req: &TMGetLedger,
        use_v2_3: bool,
    ) -> TMLedgerData {
        let cookie = req.request_cookie.map(|c| c as u32);
        let Ok(node_ids) = req.parsed_node_ids() else {
            return empty_ledger_reply(hash, seq, req.itype, cookie, TMReplyError::ReBadRequest);
        };
        let depth = req.query_depth.unwrap_or(0);
        match TMLedgerData::from_shamap_nodes(hash, seq, req.itype, map, &node_ids, depth, use_v2_3)
        {
            Ok(data) => data.with_request_cookie(cookie),
            Err(_) => empty_ledger_reply(hash, seq, req.itype, cookie, TMReplyError::ReNoNode),
        }
    }

    /// Serves an inbound [`TMGetLedger`] request from local [`LedgerManager`] state
    /// (resolving any non-resident ledger inline — primarily used in tests).
    pub fn build_get_ledger_reply(
        &self,
        peer_id: PeerId,
        req: &TMGetLedger,
        ledger_mgr: &mut LedgerManager,
    ) -> TMLedgerData {
        match self.prepare_get_ledger_reply(peer_id, req, ledger_mgr) {
            GetLedgerReply::Ready(data) => data,
            GetLedgerReply::OffloadSnapshot { snap, use_v2_3 } => {
                reply_from_snapshot(&snap, req, use_v2_3)
            }
            GetLedgerReply::OffloadMap {
                hash,
                seq,
                map,
                use_v2_3,
            } => Self::reply_from_map(hash, seq, &map, req, use_v2_3),
            GetLedgerReply::Offload { hash, use_v2_3, .. } => {
                let store = ledger_mgr.node_store();
                serve_get_ledger_from_store(store.as_ref(), hash, req, use_v2_3)
            }
            GetLedgerReply::OffloadFlat {
                hash,
                header,
                node_ids,
                use_v2_3,
            } => {
                let cookie = req.request_cookie.map(|c| c as u32);
                if let Some(flat) = ledger_mgr.flat_state() {
                    serve_get_ledger_from_flat(
                        flat.as_ref(),
                        hash,
                        &header,
                        &node_ids,
                        cookie,
                        use_v2_3,
                    )
                } else {
                    empty_ledger_reply(
                        hash,
                        header.ledger_seq,
                        TMLedgerInfoType::LiAsNode,
                        cookie,
                        TMReplyError::ReNoLedger,
                    )
                }
            }
        }
    }

    /// Prepares a `TMGetLedger` reply without ever triggering a full-ledger disk reload
    /// (`load_ledger`) on the main validator event loop.
    pub fn prepare_get_ledger_reply(
        &self,
        peer_id: PeerId,
        req: &TMGetLedger,
        ledger_mgr: &LedgerManager,
    ) -> GetLedgerReply {
        let cookie = req.request_cookie.map(|c| c as u32);
        let fallback_hash = req.ledger_hash.unwrap_or(Hash256::ZERO);
        let fallback_seq = req.ledger_seq.unwrap_or(0);

        if let Err(e) = req.validate() {
            debug!(?peer_id, error = %e, "invalid TMGetLedger request");
            return GetLedgerReply::Ready(empty_ledger_reply(
                fallback_hash,
                fallback_seq,
                req.itype,
                cookie,
                TMReplyError::ReBadRequest,
            ));
        }

        let use_v2_3 = self
            .peer_versions
            .get(&peer_id)
            .is_some_and(|v| *v >= ProtocolVersion::V2_3);

        if req.itype == TMLedgerInfoType::LiTsCandidate {
            let Some(tx_set_hash) = req.ledger_hash else {
                return GetLedgerReply::Ready(empty_ledger_reply(
                    Hash256::ZERO,
                    0,
                    TMLedgerInfoType::LiTsCandidate,
                    cookie,
                    TMReplyError::ReBadRequest,
                ));
            };
            let Some(tx_set) = ledger_mgr.get_tx_set_cached(&tx_set_hash) else {
                return GetLedgerReply::Ready(empty_ledger_reply(
                    tx_set_hash,
                    0,
                    TMLedgerInfoType::LiTsCandidate,
                    cookie,
                    TMReplyError::ReNoLedger,
                ));
            };
            let Ok(_node_ids) = req.parsed_node_ids() else {
                return GetLedgerReply::Ready(empty_ledger_reply(
                    tx_set_hash,
                    0,
                    TMLedgerInfoType::LiTsCandidate,
                    cookie,
                    TMReplyError::ReBadRequest,
                ));
            };
            return GetLedgerReply::OffloadMap {
                hash: tx_set_hash,
                seq: 0,
                map: Box::new(tx_set.shamap().clone()),
                use_v2_3,
            };
        }

        let target_hash = if let Some(hash) = req.ledger_hash {
            Some(hash)
        } else if let Some(seq) = req.ledger_seq {
            ledger_mgr.hash_for_seq(seq)
        } else if req.ltype == Some(TMLedgerType::LtClosed) {
            Some(ledger_mgr.lcl().1)
        } else {
            None
        };

        let Some(hash) = target_hash else {
            return GetLedgerReply::Ready(empty_ledger_reply(
                fallback_hash,
                fallback_seq,
                req.itype,
                cookie,
                TMReplyError::ReNoLedger,
            ));
        };

        if let Some(snap) = ledger_mgr.get_resident_snapshot(&hash) {
            return GetLedgerReply::OffloadSnapshot {
                snap: Box::new(snap),
                use_v2_3,
            };
        }

        let Some(header) = ledger_mgr.get_header(&hash) else {
            return GetLedgerReply::Ready(empty_ledger_reply(
                hash,
                fallback_seq,
                req.itype,
                cookie,
                TMReplyError::ReNoLedger,
            ));
        };

        if req.itype == TMLedgerInfoType::LiBase {
            return GetLedgerReply::Ready(
                match TMLedgerData::from_ledger_base(&header, None, None, cookie) {
                    Ok(data) => data,
                    Err(_) => empty_ledger_reply(
                        hash,
                        header.ledger_seq,
                        TMLedgerInfoType::LiBase,
                        cookie,
                        TMReplyError::ReNoLedger,
                    ),
                },
            );
        }

        let Ok(node_ids) = req.parsed_node_ids() else {
            return GetLedgerReply::Ready(empty_ledger_reply(
                hash,
                header.ledger_seq,
                req.itype,
                cookie,
                TMReplyError::ReBadRequest,
            ));
        };

        // Fast path: serve `LiAsNode` directly from Bonneville `FlatState` on a blocking
        // worker thread so neither `Mutex<FlatState>` contention nor log `pread`s ever
        // stall the validator's main `overlay_bulk` event loop.
        if req.itype == TMLedgerInfoType::LiAsNode && ledger_mgr.uses_bonneville_only_state() {
            return GetLedgerReply::OffloadFlat {
                hash,
                header: Box::new(header),
                node_ids,
                use_v2_3,
            };
        }

        // Fast path: serve `LiTxNode` from the lightweight resident `flat_tx_cache` off-loop.
        if req.itype == TMLedgerInfoType::LiTxNode {
            if let Some(tx_map) = ledger_mgr.get_resident_tx_map(&hash) {
                return GetLedgerReply::OffloadMap {
                    hash,
                    seq: header.ledger_seq,
                    map: Box::new(tx_map),
                    use_v2_3,
                };
            }
        }

        GetLedgerReply::Offload {
            hash,
            seq: header.ledger_seq,
            use_v2_3,
        }
    }

    /// Initiates acquisition of a candidate [`TxSet`] if not already pending.
    pub async fn start_acquire_tx_set(
        &mut self,
        tx_set_hash: Hash256,
        now_ms: u64,
        overlay: &OverlayHandle,
    ) {
        self.start_acquire_tx_set_with_peer(tx_set_hash, None, now_ms, overlay)
            .await;
    }

    /// Records a peer that explicitly announced `TMHaveSet(TsHave)` for `tx_set_hash`.
    /// Stored even before acquisition starts so initial hedged fetches prioritize it.
    pub fn record_have_tx_set(&mut self, tx_set_hash: Hash256, peer: PeerId) {
        if tx_set_hash.is_zero() || self.rejected_oversized_tx_sets.contains(&tx_set_hash) {
            return;
        }
        if !self.have_set_peers.contains_key(&tx_set_hash)
            && self.have_set_peers.len() >= MAX_PENDING_SYNCS
        {
            if let Some(evict_key) = self
                .have_set_peers
                .keys()
                .find(|k| !self.pending_tx_sets.contains_key(*k))
                .copied()
                .or_else(|| self.have_set_peers.keys().next().copied())
            {
                self.have_set_peers.remove(&evict_key);
            }
        }
        let peers = self.have_set_peers.entry(tx_set_hash).or_default();
        if !peers.contains(&peer) && peers.len() < 16 {
            peers.push(peer);
        }
        if let Some(existing) = self.pending_tx_sets.get_mut(&tx_set_hash) {
            existing.failed_peers.remove(&peer);
            if !existing.have_peers.contains(&peer) && existing.have_peers.len() < 16 {
                existing.have_peers.push(peer);
            }
        }
    }

    /// Adds a peer hint for an already-pending [`TxSet`] acquisition (e.g. when additional
    /// peers relay proposals referencing the same `tx_set_hash`).
    pub fn add_tx_set_hint(&mut self, tx_set_hash: Hash256, peer: PeerId) {
        if let Some(existing) = self.pending_tx_sets.get_mut(&tx_set_hash) {
            existing.failed_peers.remove(&peer);
            if !existing.hint_peers.contains(&peer) && existing.hint_peers.len() < 16 {
                existing.hint_peers.push(peer);
            }
        }
    }

    /// Drops stale candidate [`TxSet`] acquisitions when consensus advances to a new round,
    /// preventing previous-round sets from consuming peer slots or `MAX_PENDING_SYNCS`.
    pub fn clear_pending_tx_sets(&mut self) {
        self.pending_tx_sets.clear();
        self.have_set_peers.clear();
    }

    fn record_rejected_oversized_tx_set(&mut self, hash: Hash256) {
        if self.rejected_oversized_tx_sets.contains(&hash) {
            return;
        }
        while self.rejected_oversized_tx_sets.len() >= MAX_REJECTED_OVERSIZED_TX_SETS {
            let Some(oldest) = self.rejected_oversized_tx_sets_order.pop_front() else {
                break;
            };
            self.rejected_oversized_tx_sets.remove(&oldest);
        }
        self.rejected_oversized_tx_sets.insert(hash);
        self.rejected_oversized_tx_sets_order.push_back(hash);
    }

    /// Initiates (or adds a peer hint to) acquisition of a candidate [`TxSet`].
    pub async fn start_acquire_tx_set_with_peer(
        &mut self,
        tx_set_hash: Hash256,
        hint_peer: Option<PeerId>,
        now_ms: u64,
        overlay: &OverlayHandle,
    ) {
        if tx_set_hash.is_zero() {
            return;
        }
        if self.rejected_oversized_tx_sets.contains(&tx_set_hash) {
            debug!(
                %tx_set_hash,
                "skipping acquisition of previously rejected oversized candidate TxSet"
            );
            return;
        }
        if let Some(existing) = self.pending_tx_sets.get_mut(&tx_set_hash) {
            if let Some(peer) = hint_peer {
                existing.failed_peers.remove(&peer);
                if !existing.hint_peers.contains(&peer) && existing.hint_peers.len() < 16 {
                    existing.hint_peers.push(peer);
                }
            }
            return;
        }
        if self.pending_tx_sets.len() >= MAX_PENDING_SYNCS {
            // Evict the oldest/most-retried pending TxSet rather than silently
            // dropping the newest (potentially winning) proposal's TxSet.
            if let Some(evict_key) = self
                .pending_tx_sets
                .iter()
                .max_by_key(|(_, p)| (p.attempts, std::cmp::Reverse(p.last_request_ms)))
                .map(|(&k, _)| k)
            {
                self.pending_tx_sets.remove(&evict_key);
            }
        }
        let map = SHAMap::new_syncing(SHAMapKind::TransactionNoMeta, tx_set_hash.0);
        let have_peers = self
            .have_set_peers
            .get(&tx_set_hash)
            .cloned()
            .unwrap_or_default();
        let hint_peers = hint_peer.into_iter().collect();
        self.pending_tx_sets.insert(
            tx_set_hash,
            PendingTxSetSync {
                map,
                leaf_count: 0,
                leaf_bytes: 0,
                last_request_ms: now_ms,
                attempts: 0,
                frontier_gen: 0,
                have_peers,
                hint_peers,
                asked_peers: HashSet::new(),
                failed_peers: HashSet::new(),
                in_flight_requests: HashMap::new(),
            },
        );
        self.send_tx_set_requests(tx_set_hash, now_ms, overlay)
            .await;
    }

    /// Initiates acquisition of a closed ledger if not already local or pending.
    pub async fn start_acquire_ledger(
        &mut self,
        ledger_hash: Hash256,
        ledger_seq: Option<u32>,
        now_ms: u64,
        ledger_mgr: &LedgerManager,
        overlay: &OverlayHandle,
    ) {
        self.start_acquire_ledger_inner(
            ledger_hash,
            ledger_seq,
            now_ms,
            ledger_mgr,
            overlay,
            false,
        )
        .await;
    }

    async fn start_acquire_ledger_inner(
        &mut self,
        ledger_hash: Hash256,
        ledger_seq: Option<u32>,
        now_ms: u64,
        ledger_mgr: &LedgerManager,
        overlay: &OverlayHandle,
        is_backfill: bool,
    ) {
        let already_have = if is_backfill {
            ledger_mgr.has_ledger(&ledger_hash)
        } else {
            ledger_mgr.has_executable_ledger(&ledger_hash)
        };
        if ledger_hash.is_zero() || already_have {
            return;
        }
        if let Some(existing) = self.pending_ledgers.get_mut(&ledger_hash) {
            // Upgrade a historical backfill entry to live priority if consensus now needs it.
            if !is_backfill {
                existing.is_backfill = false;
            }
            return;
        }
        if self.pending_ledgers.len() >= MAX_PENDING_SYNCS {
            if is_backfill {
                return;
            }
            // Evict the lowest-priority non-active entry (preferring backfill, then lowest seq)
            // so live tip headers are never dropped during a long catchup.
            let victim = self
                .pending_ledgers
                .iter()
                .filter(|(_, e)| {
                    matches!(
                        e.stage,
                        LedgerSyncStage::HeaderOnly { .. } | LedgerSyncStage::AwaitingBase
                    )
                })
                .min_by_key(|(_, e)| (!e.is_backfill, e.ledger_seq))
                .map(|(h, _)| *h);
            let Some(v) = victim else {
                return;
            };
            self.pending_ledgers.remove(&v);
        }
        self.pending_ledgers.insert(
            ledger_hash,
            PendingLedgerSync {
                ledger_seq,
                stage: LedgerSyncStage::AwaitingBase,
                last_request_ms: now_ms,
                attempts: 0,
                is_backfill,
            },
        );
        self.send_base_request(ledger_hash, now_ms, overlay).await;
    }

    /// Walks backward from `tip` through locally present ledgers and initiates
    /// `AcquireLedger` for the nearest missing ancestor so skipped intermediate
    /// ledgers (`validated_seq+1..lcl_seq`) are backfilled contiguously.
    pub async fn backfill_missing_ancestors(
        &mut self,
        tip: &LedgerHeader,
        now_ms: u64,
        ledger_mgr: &LedgerManager,
        overlay: &OverlayHandle,
    ) {
        // Pause historical backfill while catching up to the live network tip so
        // peer slots and the single resident tree stay dedicated to consensus.
        // Use the lower median of peer-reported sequences rather than max so a
        // single untrusted peer reporting `u32::MAX` cannot halt ancestor backfill.
        if !self.peer_ledger_seqs.is_empty() {
            let mut seqs: Vec<u32> = self.peer_ledger_seqs.values().copied().collect();
            seqs.sort_unstable();
            let peer_tip = seqs[(seqs.len() - 1) / 2];
            if tip.ledger_seq.saturating_add(1) < peer_tip {
                return;
            }
        }
        let min_backfill_seq = if ledger_mgr.uses_bonneville_only_state() {
            tip.ledger_seq.saturating_sub(256)
        } else {
            1
        };
        let mut cur_seq = tip.ledger_seq;
        let mut cur_parent = Hash256(tip.parent_hash);
        let mut visited = HashSet::new();
        while cur_seq > min_backfill_seq && !cur_parent.is_zero() {
            if !visited.insert(cur_parent) {
                break;
            }
            let parent_seq = cur_seq.saturating_sub(1);
            if !ledger_mgr.has_ledger(&cur_parent) {
                self.start_acquire_ledger_inner(
                    cur_parent,
                    Some(parent_seq),
                    now_ms,
                    ledger_mgr,
                    overlay,
                    true,
                )
                .await;
                break;
            }
            // Headers answer ancestry without loading any state or transaction trees.
            let Some(parent_header) = ledger_mgr.get_header(&cur_parent) else {
                break;
            };
            if parent_header.ledger_seq >= cur_seq {
                break;
            }
            cur_seq = parent_header.ledger_seq;
            cur_parent = Hash256(parent_header.parent_hash);
        }
    }

    fn slot_matches_reply(
        slot: &PeerSlot,
        hash: Hash256,
        info_type: TMLedgerInfoType,
        cookie: Option<u32>,
    ) -> bool {
        slot.state == PeerSlotState::Sent
            && slot.hash == hash
            && slot.kind.matches_info_type(info_type)
            && cookie.is_none_or(|c| c == slot.request)
    }

    /// Processes an incoming [`TMLedgerData`] response.
    ///
    /// Candidate `TxSet` replies complete inline (`CompletedSync::TxSet`). Ledger
    /// node replies are handed off to the off-loop coordinator and keep the peer's
    /// slot occupied until the coordinator emits [`FetchEvent::ReplyAcked`].
    pub async fn handle_ledger_data(
        &mut self,
        peer_id: PeerId,
        ldata: TMLedgerData,
        now_ms: u64,
        ledger_mgr: &mut LedgerManager,
        overlay: &OverlayHandle,
    ) -> Result<Option<CompletedSync>, ValidatorError> {
        if ldata.info_type == TMLedgerInfoType::LiTsCandidate {
            return self
                .handle_tx_set_data(peer_id, &ldata, now_ms, ledger_mgr, overlay)
                .await;
        }

        let hash = ldata.ledger_hash;
        if let Some(err) = ldata.error {
            warn!(%hash, error = ?err, "ledger data reply carried an error");
            let is_base = ldata.info_type == TMLedgerInfoType::LiBase;
            let slots = if is_base {
                &mut self.base_slots
            } else {
                &mut self.peer_slots
            };
            let matched = slots.get(&peer_id).is_some_and(|slot| {
                Self::slot_matches_reply(slot, hash, ldata.info_type, ldata.request_cookie)
            });
            if matched {
                let removed = slots.remove(&peer_id);
                self.stalled_peers.insert(peer_id, now_ms);
                let is_backfill = self
                    .pending_ledgers
                    .get(&hash)
                    .is_some_and(|e| e.is_backfill);
                self.peer_model.record_error(peer_id, is_backfill);
                if let Some(slot) = removed {
                    match slot.kind {
                        PeerSlotKind::Base => {
                            self.send_base_request(hash, now_ms, overlay).await;
                        }
                        PeerSlotKind::Nodes { acq, batch, .. } => {
                            if err == TMReplyError::ReNoLedger {
                                self.no_ledger_peers.entry(acq).or_default().insert(peer_id);
                            }
                            self.release_batch_if_unowned(acq, batch);
                        }
                    }
                }
                if !is_base {
                    self.dispatch_active_asks(now_ms, overlay).await;
                }
            }
            return Ok(None);
        }

        match ldata.info_type {
            TMLedgerInfoType::LiBase => {
                let matched = self.base_slots.get(&peer_id).is_some_and(|slot| {
                    Self::slot_matches_reply(
                        slot,
                        hash,
                        TMLedgerInfoType::LiBase,
                        ldata.request_cookie,
                    )
                });
                if !matched {
                    debug!(%hash, ?peer_id, "ignoring unsolicited or stale LiBase reply");
                    return Ok(None);
                }
                if let Some(slot) = self.base_slots.remove(&peer_id) {
                    self.record_peer_rtt(peer_id, now_ms.saturating_sub(slot.sent_ms));
                }

                if !self
                    .pending_ledgers
                    .get(&hash)
                    .is_some_and(|entry| matches!(entry.stage, LedgerSyncStage::AwaitingBase))
                {
                    return Ok(None);
                }
                if ledger_mgr.has_executable_ledger(&hash) {
                    self.pending_ledgers.remove(&hash);
                    return Ok(None);
                }

                let (header, state_root_wire, tx_root_wire) = match ldata.decode_base_header() {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(%hash, error = %e, "ignoring malformed LiBase response");
                        self.stalled_peers.insert(peer_id, now_ms);
                        self.peer_model
                            .record_reply(peer_id, 100, 0, 1, true, false);
                        self.send_base_request(hash, now_ms, overlay).await;
                        return Ok(None);
                    }
                };
                if let Some((expected_seq, is_backfill)) = self
                    .pending_ledgers
                    .get(&hash)
                    .and_then(|entry| entry.ledger_seq.map(|seq| (seq, entry.is_backfill)))
                {
                    if expected_seq != 0 && expected_seq != header.ledger_seq {
                        if is_backfill {
                            warn!(
                                %hash,
                                expected_seq,
                                got_seq = header.ledger_seq,
                                "ignoring LiBase response with mismatched ledger_seq"
                            );
                            self.stalled_peers.insert(peer_id, now_ms);
                            self.peer_model
                                .record_reply(peer_id, 100, 0, 1, true, false);
                            self.send_base_request(hash, now_ms, overlay).await;
                            return Ok(None);
                        }
                        debug!(
                            %hash,
                            hint_seq = expected_seq,
                            verified_seq = header.ledger_seq,
                            "accepting LWR0-verified LiBase header despite mismatched non-backfill ledger_seq hint"
                        );
                    }
                }
                self.stalled_peers.remove(&peer_id);
                self.cancel_hedged_base_slots(hash, now_ms);
                let state_root = state_root_wire.map(ToOwned::to_owned);
                let tx_root = tx_root_wire.map(ToOwned::to_owned);

                info!(
                    %hash,
                    seq = header.ledger_seq,
                    "pinned ledger header applied"
                );
                let is_live = if let Some(entry) = self.pending_ledgers.get_mut(&hash) {
                    entry.ledger_seq = Some(header.ledger_seq);
                    entry.last_request_ms = now_ms;
                    entry.attempts = 0;
                    !entry.is_backfill
                } else {
                    false
                };

                // Live consensus ledgers immediately preempt any active historical backfill
                // so recovery never waits behind background ancestor backfill.
                if is_live && self.resident_tree_count() >= MAX_RESIDENT_SYNC_TREES {
                    self.preempt_active_backfill();
                }

                if self.resident_tree_count() < MAX_RESIDENT_SYNC_TREES {
                    self.activate_fetch(
                        hash, header, state_root, tx_root, now_ms, ledger_mgr, overlay,
                    )
                    .await;
                } else if let Some(entry) = self.pending_ledgers.get_mut(&hash) {
                    // Metadata only while another ledger holds the single resident slot.
                    entry.stage = LedgerSyncStage::HeaderOnly {
                        header: Box::new(header),
                    };
                }
                Ok(None)
            }
            TMLedgerInfoType::LiAsNode | TMLedgerInfoType::LiTxNode => {
                let Some(slot) = self.peer_slots.get_mut(&peer_id) else {
                    debug!(%hash, ?peer_id, "ignoring unsolicited or expired node reply");
                    return Ok(None);
                };
                if !Self::slot_matches_reply(slot, hash, ldata.info_type, ldata.request_cookie) {
                    self.stale_replies_ignored_total =
                        self.stale_replies_ignored_total.saturating_add(1);
                    debug!(
                        %hash,
                        ?peer_id,
                        expected_req = slot.request,
                        got_cookie = ?ldata.request_cookie,
                        "ignoring stale node reply without clearing newer peer slot"
                    );
                    return Ok(None);
                }
                let PeerSlotKind::Nodes { acq, batch, map } = slot.kind else {
                    return Ok(None);
                };
                let request = slot.request;
                let rtt_ms = now_ms.saturating_sub(slot.sent_ms);
                // Keep the peer slot occupied until the coordinator acknowledges that every
                // shard touched by this reply has finished applying its nodes.
                slot.state = PeerSlotState::Applying;
                self.stalled_peers.remove(&peer_id);
                self.record_peer_rtt(peer_id, rtt_ms);

                if let Some(entry) = self.pending_ledgers.get_mut(&hash) {
                    if matches!(entry.stage, LedgerSyncStage::Active { acq: a, .. } if a == acq) {
                        entry.last_request_ms = now_ms;
                    }
                }

                let window = overlay.peers().await.len().max(1);
                let job = ReplyJob {
                    acq,
                    peer: peer_id,
                    request,
                    map,
                    batch: Some(batch),
                    nodes: ldata.nodes,
                    window,
                };
                if self
                    .fetch
                    .try_submit(Command::Reply(Box::new(job)))
                    .is_err()
                {
                    warn!(%hash, ?peer_id, acq, batch, "fetch coordinator command queue full; releasing batch");
                    if self
                        .peer_slots
                        .get(&peer_id)
                        .is_some_and(|s| s.request == request)
                    {
                        self.peer_slots.remove(&peer_id);
                    }
                    self.release_batch_if_unowned(acq, batch);
                } else {
                    self.cancel_hedged_node_slots(acq, batch, peer_id, now_ms);
                }
                Ok(None)
            }
            TMLedgerInfoType::LiTsCandidate => Ok(None),
        }
    }

    /// Processes an event emitted by the off-loop fetch coordinator.
    ///
    /// When the coordinator finishes a ledger, the entry transitions to
    /// `AwaitingStorage` (keeping `resident_tree_count() == 1`) and returns the
    /// verified [`FinishedFetch`] for persistence. The caller must call
    /// [`Self::complete_storage`] once storage succeeds or fails.
    pub(crate) async fn handle_fetch_event(
        &mut self,
        event: FetchEvent,
        now_ms: u64,
        ledger_mgr: &LedgerManager,
        overlay: &OverlayHandle,
    ) -> Option<FinishedFetch> {
        match event {
            FetchEvent::ReplyAcked {
                acq,
                peer,
                request,
                applied,
                unused,
                bad_peer,
            } => {
                if bad_peer {
                    self.stalled_peers.insert(peer, now_ms);
                }
                // Only clear the peer's slot if this ack matches the exact active request;
                // a stale acknowledgement must never clear a newer slot.
                let matched_slot = self.peer_slots.get(&peer).and_then(|slot| {
                    if slot.request == request {
                        if let PeerSlotKind::Nodes {
                            acq: slot_acq,
                            batch,
                            ..
                        } = slot.kind
                        {
                            if slot_acq == acq {
                                return Some((slot.sent_ms, batch));
                            }
                        }
                    }
                    None
                });
                if let Some((sent_ms, batch)) = matched_slot {
                    self.in_flight_batch_ids.remove(&(acq, batch));
                    self.hedged_batches.remove(&(acq, batch));
                    self.nodes_applied_total =
                        self.nodes_applied_total.saturating_add(applied as u64);
                    self.nodes_unused_total = self.nodes_unused_total.saturating_add(unused as u64);
                    let mut is_backfill = false;
                    if let Some(entry) = self.pending_ledgers.values_mut().find(|entry| {
                        matches!(entry.stage, LedgerSyncStage::Active { acq: a, .. } if a == acq)
                    }) {
                        is_backfill = entry.is_backfill;
                        if applied > 0 {
                            entry.attempts = 0;
                            if let LedgerSyncStage::Active {
                                last_progress_ms,
                                nodes_applied,
                                ..
                            } = &mut entry.stage
                            {
                                *last_progress_ms = now_ms;
                                *nodes_applied = nodes_applied.saturating_add(applied as u64);
                            }
                        }
                    }
                    self.peer_model.record_reply(
                        peer,
                        now_ms.saturating_sub(sent_ms),
                        applied,
                        unused,
                        bad_peer,
                        is_backfill,
                    );
                    debug!(
                        ?peer,
                        acq, request, applied, unused, "peer reply acknowledged"
                    );
                    self.peer_slots.remove(&peer);
                } else {
                    if bad_peer {
                        self.peer_model.record_reply(peer, 100, 0, 1, true, false);
                    }
                    self.stale_acks_ignored_total = self.stale_acks_ignored_total.saturating_add(1);
                    debug!(
                        ?peer,
                        acq,
                        request,
                        applied,
                        unused,
                        "ignoring stale ReplyAcked that does not match current peer slot"
                    );
                }
                self.dispatch_active_asks(now_ms, overlay).await;
                None
            }
            FetchEvent::Asks { acq, batches } => {
                if let Some(entry) = self.pending_ledgers.values_mut().find(|entry| {
                    matches!(entry.stage, LedgerSyncStage::Active { acq: a, .. } if a == acq)
                }) {
                    if let LedgerSyncStage::Active { queued_batches, .. } = &mut entry.stage {
                        queued_batches.extend(batches);
                    }
                }
                self.dispatch_active_asks(now_ms, overlay).await;
                None
            }
            FetchEvent::Failed { acq, reason } => {
                warn!(acq, reason, "off-loop ledger fetch failed");
                self.clear_slots_for_acq(acq);
                self.pending_ledgers.retain(|_, entry| {
                    !matches!(entry.stage, LedgerSyncStage::Active { acq: a, .. } if a == acq)
                });
                self.promote_next_header(now_ms, ledger_mgr, overlay).await;
                None
            }
            FetchEvent::Finished(finished) => {
                let finished = *finished;
                self.clear_slots_for_acq(finished.acq);
                if let Some(entry) = self.pending_ledgers.get_mut(&finished.hash) {
                    if let LedgerSyncStage::Active {
                        acq, started_ms, ..
                    } = entry.stage
                    {
                        if acq == finished.acq {
                            self.last_ledger_acquire_ms = now_ms.saturating_sub(started_ms);
                            entry.stage = LedgerSyncStage::AwaitingStorage;
                            return Some(finished);
                        }
                    }
                }
                None
            }
        }
    }

    /// Releases the single resident acquisition slot after persistence of `hash`
    /// completes (or fails), schedules ancestor backfill on success, and promotes
    /// the next queued `HeaderOnly` ledger if any.
    pub(crate) async fn complete_storage(
        &mut self,
        hash: Hash256,
        stored_header: Option<&LedgerHeader>,
        now_ms: u64,
        ledger_mgr: &LedgerManager,
        overlay: &OverlayHandle,
    ) {
        if let Some(entry) = self.pending_ledgers.get(&hash) {
            if matches!(entry.stage, LedgerSyncStage::AwaitingStorage) {
                self.pending_ledgers.remove(&hash);
            }
        }
        if let Some(header) = stored_header {
            self.backfill_missing_ancestors(header, now_ms, ledger_mgr, overlay)
                .await;
        }
        self.promote_next_header(now_ms, ledger_mgr, overlay).await;
    }

    fn clear_slots_for_acq(&mut self, acq: u64) {
        self.peer_slots.retain(|_, slot| {
            !matches!(slot.kind, PeerSlotKind::Nodes { acq: slot_acq, .. } if slot_acq == acq)
        });
        self.in_flight_batch_ids.retain(|&(a, _), _| a != acq);
        self.hedged_batches.retain(|&(a, _)| a != acq);
        self.no_ledger_peers.remove(&acq);
    }

    /// Immediately yields the single resident slot if a historical backfill ledger is `Active`,
    /// demoting it back to `HeaderOnly` so live consensus recovery never waits behind backfill.
    fn preempt_active_backfill(&mut self) -> bool {
        let active_backfill = self.pending_ledgers.iter().find_map(|(&hash, entry)| {
            if !entry.is_backfill {
                return None;
            }
            if let LedgerSyncStage::Active { acq, .. } = &entry.stage {
                Some((hash, *acq))
            } else {
                None
            }
        });
        let Some((hash, acq)) = active_backfill else {
            return false;
        };
        if let Some(entry) = self.pending_ledgers.get_mut(&hash) {
            let prev = std::mem::replace(&mut entry.stage, LedgerSyncStage::AwaitingBase);
            if let LedgerSyncStage::Active { header, .. } = prev {
                info!(
                    %hash,
                    seq = header.ledger_seq,
                    acq,
                    "preempting active backfill ledger for live consensus recovery"
                );
                entry.stage = LedgerSyncStage::HeaderOnly { header };
            }
        }
        self.clear_slots_for_acq(acq);
        self.fetch.submit_control(Command::Abort { acq });
        true
    }

    /// Aborts a stalled `Active` acquisition when either:
    /// 1. It is a backfill ledger and any live `HeaderOnly` ledger is waiting,
    /// 2. It has applied zero nodes for `ACTIVE_STALL_PREEMPT_MS` while a newer live
    ///    `HeaderOnly` ledger is queued, or
    /// 3. It has applied zero nodes for `ACTIVE_HARD_STALL_MS` (hard ceiling).
    fn preempt_stalled_active(&mut self, now_ms: u64) {
        let newest_live_header_seq = self
            .pending_ledgers
            .values()
            .filter_map(|entry| {
                if entry.is_backfill {
                    return None;
                }
                match &entry.stage {
                    LedgerSyncStage::HeaderOnly { header } => Some(header.ledger_seq),
                    _ => None,
                }
            })
            .max();

        let active_info = self.pending_ledgers.iter().find_map(|(&hash, entry)| {
            if let LedgerSyncStage::Active {
                acq,
                header,
                last_progress_ms,
                nodes_applied,
                ..
            } = &entry.stage
            {
                Some((
                    hash,
                    *acq,
                    header.ledger_seq,
                    *last_progress_ms,
                    *nodes_applied,
                    entry.is_backfill,
                ))
            } else {
                None
            }
        });
        let Some((hash, acq, active_seq, last_progress_ms, nodes_applied, is_backfill)) =
            active_info
        else {
            return;
        };

        if is_backfill && newest_live_header_seq.is_some() {
            self.preempt_active_backfill();
            return;
        }

        let stalled_ms = now_ms.saturating_sub(last_progress_ms);
        let superseded = newest_live_header_seq.is_some_and(|seq| seq > active_seq);
        let no_ledger_count = self.no_ledger_peers.get(&acq).map_or(0, HashSet::len);
        let pruned_by_peers = !is_backfill
            && nodes_applied < PRUNED_PREEMPT_MAX_NODES
            && no_ledger_count >= PRUNED_PREEMPT_MIN_PEERS
            && newest_live_header_seq
                .is_some_and(|seq| seq.saturating_sub(active_seq) > PRUNED_TARGET_AGE_LEDGERS);
        if (superseded && stalled_ms >= ACTIVE_STALL_PREEMPT_MS)
            || stalled_ms >= ACTIVE_HARD_STALL_MS
            || pruned_by_peers
        {
            warn!(
                %hash,
                seq = active_seq,
                acq,
                stalled_ms,
                nodes_applied,
                no_ledger_peers = no_ledger_count,
                pruned_by_peers,
                newest_live_header_seq = ?newest_live_header_seq,
                "aborting stalled active ledger acquisition to unblock sync"
            );
            self.pending_ledgers.remove(&hash);
            self.clear_slots_for_acq(acq);
            self.fetch.submit_control(Command::Abort { acq });
        }
    }

    /// Builds an `O(1)` Bonneville [`xrpl_shamap::ExternalBase`] pruning predicate for
    /// `target_seq` whenever Bonneville holds a non-genesis state (`tip_seq > 1`),
    /// covering forward catchup (`target_seq > tip_seq`), same-seq fork recovery
    /// (`target_seq == tip_seq`), and historical ancestor backfill (`target_seq < tip_seq`).
    ///
    /// Without this, `target_seq <= tip_seq` fell back to `external_base = None` with
    /// `base = None` in Bonneville-only mode, causing `SyncShard::frontier` to recursively
    /// hydrate the entire ~20M-node Mainnet state tree through `local_node_source` on every
    /// backfill or fork-recovery acquisition.
    fn bonneville_external_base(
        ledger_mgr: &LedgerManager,
        target_seq: u32,
    ) -> Option<xrpl_shamap::ExternalBase> {
        if let Some(ext) = ledger_mgr.external_state_base(target_seq) {
            return Some(ext);
        }
        let flat_lock = ledger_mgr.flat_state()?;
        let (tip_seq, base_seq) = {
            let g = flat_lock.lock().ok()?;
            let tip = g.latest_seq();
            if tip <= 1 {
                return None;
            }
            let base = if target_seq < tip {
                if g.root_at(target_seq).is_some() {
                    Some(target_seq)
                } else {
                    let parent_seq = target_seq.saturating_sub(1);
                    (parent_seq > 0 && g.root_at(parent_seq).is_some()).then_some(parent_seq)
                }
            } else {
                Some(tip)
            };
            (tip, base)
        };
        // For `target_seq < tip_seq`:
        // - When Bonneville retains `base_seq` (`target_seq` or `target_seq - 1`),
        //   `commit_flat_locked` diffs against `base_seq`, so only prune a subtree when it
        //   matches BOTH `tip_seq` and `base_seq` to prevent `diff_flat_seq_to_shamap` from
        //   hitting an unloaded subtree whose hash matched `tip_seq` but differs from `base_seq`.
        // - When Bonneville retains neither (`base_seq == None`, e.g. multi-ledger gap backfill),
        //   `commit_flat_locked` skips state diffing (`Ok((false, None))`) and only persists the
        //   header + tx map, so pruning against `tip_seq` avoids hydrating the entire ~20M-node
        //   Mainnet state tree into RAM and OOM-killing the node.
        Some(std::sync::Arc::new(
            move |depth: u8, path: &[u8; 32], hash: &[u8; 32]| {
                flat_lock.lock().ok().is_some_and(|g| {
                    let matches_tip = g.slot_hash_at(tip_seq, depth, path) == Some(*hash);
                    match base_seq {
                        Some(b) if target_seq < tip_seq => {
                            matches_tip && g.slot_hash_at(b, depth, path) == Some(*hash)
                        }
                        _ => matches_tip,
                    }
                })
            },
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn activate_fetch(
        &mut self,
        hash: Hash256,
        header: LedgerHeader,
        state_root: Option<Vec<u8>>,
        tx_root: Option<Vec<u8>>,
        now_ms: u64,
        ledger_mgr: &LedgerManager,
        overlay: &OverlayHandle,
    ) {
        let acq = self.alloc_acq();
        let (base, external_base) = if ledger_mgr.uses_bonneville_only_state() {
            (
                None,
                Self::bonneville_external_base(ledger_mgr, header.ledger_seq),
            )
        } else {
            let base = ledger_mgr
                .resident_base_state(header.ledger_seq)
                .map(|(_, map)| map);
            let external_base = if base.is_none() {
                Self::bonneville_external_base(ledger_mgr, header.ledger_seq)
            } else {
                None
            };
            (base, external_base)
        };
        let has_state_base = base.is_some() || external_base.is_some();
        let local = (!ledger_mgr.is_store_empty()).then(|| ledger_mgr.local_node_source());
        let window = overlay.peers().await.len().max(1);
        if let Some(entry) = self.pending_ledgers.get_mut(&hash) {
            entry.ledger_seq = Some(header.ledger_seq);
            entry.last_request_ms = now_ms;
            entry.attempts = 0;
            entry.stage = LedgerSyncStage::Active {
                acq,
                header: Box::new(header.clone()),
                queued_batches: VecDeque::new(),
                started_ms: now_ms,
                last_progress_ms: now_ms,
                nodes_applied: 0,
                has_state_base,
            };
        }
        self.last_progress_log_ms = now_ms;
        self.last_progress_log_nodes = self.nodes_applied_total;
        self.fetch
            .submit_control(Command::Begin(Box::new(BeginFetch {
                acq,
                hash,
                header,
                base,
                external_base,
                state_root,
                tx_root,
                local,
                window,
            })));
    }

    /// Promotes the highest-sequence `HeaderOnly` ledger into the single resident slot
    /// when no ledger is currently `Active` or `AwaitingStorage`.
    async fn promote_next_header(
        &mut self,
        now_ms: u64,
        ledger_mgr: &LedgerManager,
        overlay: &OverlayHandle,
    ) {
        if self.resident_tree_count() >= MAX_RESIDENT_SYNC_TREES {
            return;
        }
        let next = self
            .pending_ledgers
            .iter()
            .filter_map(|(&hash, entry)| match &entry.stage {
                LedgerSyncStage::HeaderOnly { header } => {
                    Some((!entry.is_backfill, header.ledger_seq, hash))
                }
                _ => None,
            })
            .max_by_key(|&(live, seq, hash)| (live, seq, hash));
        let Some((_, _, hash)) = next else {
            return;
        };
        if ledger_mgr.has_executable_ledger(&hash) {
            self.pending_ledgers.remove(&hash);
            return;
        }
        let header = match self.pending_ledgers.get(&hash).map(|e| &e.stage) {
            Some(LedgerSyncStage::HeaderOnly { header }) => (**header).clone(),
            _ => return,
        };
        self.activate_fetch(hash, header, None, None, now_ms, ledger_mgr, overlay)
            .await;
    }

    async fn handle_tx_set_data(
        &mut self,
        peer_id: PeerId,
        ldata: &TMLedgerData,
        now_ms: u64,
        ledger_mgr: &mut LedgerManager,
        overlay: &OverlayHandle,
    ) -> Result<Option<CompletedSync>, ValidatorError> {
        let hash = ldata.ledger_hash;
        let Some(entry) = self.pending_tx_sets.get_mut(&hash) else {
            return Ok(None);
        };
        let matched_req = match ldata.request_cookie {
            Some(cookie) => {
                if entry
                    .in_flight_requests
                    .get(&cookie)
                    .is_some_and(|r| r.peer == peer_id)
                {
                    entry.in_flight_requests.remove(&cookie)
                } else {
                    None
                }
            }
            None => {
                let mut iter = entry
                    .in_flight_requests
                    .iter()
                    .filter(|(_, r)| r.peer == peer_id)
                    .map(|(&c, _)| c);
                let first = iter.next();
                // Only match a cookie-less reply when unambiguous (exactly 1 in-flight request).
                if iter.next().is_none() {
                    first.and_then(|c| entry.in_flight_requests.remove(&c))
                } else {
                    None
                }
            }
        };
        let Some(req) = matched_req else {
            debug!(%hash, ?peer_id, "ignoring unsolicited or duplicate TxSet reply");
            return Ok(None);
        };
        let is_stale_frontier = req.frontier_gen < entry.frontier_gen;
        if let Some(_err) = ldata.error {
            if is_stale_frontier {
                // Never penalize a peer on the current frontier for a stale-generation reply.
                return Ok(None);
            }
            // Immediate failover: mark this peer as lacking the TxSet and ask another
            // peer right away (0 ms) without resetting `attempts`.
            entry.failed_peers.insert(peer_id);
            entry.asked_peers.insert(peer_id);
            self.send_tx_set_requests(hash, now_ms, overlay).await;
            return Ok(None);
        }
        let reply_bytes: usize = ldata
            .nodes
            .iter()
            .fold(0usize, |acc, n| acc.saturating_add(n.nodedata.len()));
        if reply_bytes > MAX_CANDIDATE_TX_SET_BYTES.saturating_mul(2) {
            warn!(
                %hash,
                ?peer_id,
                reply_bytes,
                max_bytes = MAX_CANDIDATE_TX_SET_BYTES,
                "rejecting oversized TxSet reply packet"
            );
            if !is_stale_frontier {
                entry.failed_peers.insert(peer_id);
                entry.asked_peers.insert(peer_id);
                self.send_tx_set_requests(hash, now_ms, overlay).await;
            }
            return Ok(None);
        }
        let applied_res = apply_tx_set_reply_incremental(
            ldata,
            &mut entry.map,
            &mut entry.leaf_count,
            &mut entry.leaf_bytes,
        );
        let applied = applied_res.as_ref().copied().unwrap_or(0);
        let mut oversized = entry.leaf_count > MAX_CANDIDATE_TX_SET_TXNS
            || entry.leaf_bytes > MAX_CANDIDATE_TX_SET_BYTES;
        let grafted = if !oversized && !entry.map.is_complete() {
            let missing_before = entry
                .map
                .missing_nodes(MAX_CANDIDATE_TX_SET_TXNS.saturating_add(1));
            if entry.leaf_count.saturating_add(missing_before.len()) > MAX_CANDIDATE_TX_SET_TXNS {
                oversized = true;
                0
            } else {
                let g = ledger_mgr.graft_tx_set(&mut entry.map);
                if g > 0 {
                    for (id, _) in &missing_before {
                        match entry.map.slot_at(id.depth(), id.node_id()) {
                            Ok(xrpl_shamap::SHAMapSlotView::Leaf { data, .. }) => {
                                entry.leaf_count = entry.leaf_count.saturating_add(1);
                                entry.leaf_bytes = entry.leaf_bytes.saturating_add(data.len());
                            }
                            Ok(xrpl_shamap::SHAMapSlotView::Inner { .. }) => {
                                let _ = entry.map.visit_subtree_leaves(
                                    id.depth(),
                                    id.node_id(),
                                    &mut |_k, data| {
                                        entry.leaf_count = entry.leaf_count.saturating_add(1);
                                        entry.leaf_bytes =
                                            entry.leaf_bytes.saturating_add(data.len());
                                    },
                                );
                            }
                            _ => {}
                        }
                    }
                    if entry.leaf_count > MAX_CANDIDATE_TX_SET_TXNS
                        || entry.leaf_bytes > MAX_CANDIDATE_TX_SET_BYTES
                    {
                        oversized = true;
                    }
                }
                g
            }
        } else {
            0
        };
        if oversized {
            let leaf_count = entry.leaf_count;
            let leaf_bytes = entry.leaf_bytes;
            warn!(
                %hash,
                ?peer_id,
                leaf_count,
                leaf_bytes,
                max_txns = MAX_CANDIDATE_TX_SET_TXNS,
                max_bytes = MAX_CANDIDATE_TX_SET_BYTES,
                "aborting oversized candidate TxSet acquisition"
            );
            self.pending_tx_sets.remove(&hash);
            self.have_set_peers.remove(&hash);
            self.record_rejected_oversized_tx_set(hash);
            return Ok(None);
        }
        let rtt_ms = now_ms.saturating_sub(req.sent_ms);
        let (is_complete, rtt_sample, is_duplicate_hedge) = if applied > 0 || grafted > 0 {
            let rtt_sample = (applied > 0).then_some(rtt_ms);
            self.stalled_peers.remove(&peer_id);
            entry.last_request_ms = now_ms;
            entry.attempts = 0;
            entry.frontier_gen = entry.frontier_gen.saturating_add(1);
            entry.asked_peers.clear();
            entry.failed_peers.remove(&peer_id);
            if !entry.have_peers.contains(&peer_id)
                && !entry.hint_peers.contains(&peer_id)
                && entry.hint_peers.len() < 16
            {
                entry.hint_peers.insert(0, peer_id);
            }
            (entry.map.is_complete(), rtt_sample, false)
        } else if is_stale_frontier {
            // Late duplicate hedged reply for nodes already applied by a faster peer:
            // record RTT only if the reply parsed cleanly and returned nodes, without
            // penalizing the peer, inflating `nodes_unused_total`, burning `attempts`,
            // or triggering a spurious retry.
            let rtt_sample = (applied_res.is_ok() && !ldata.nodes.is_empty()).then_some(rtt_ms);
            (entry.map.is_complete(), rtt_sample, true)
        } else {
            entry.failed_peers.insert(peer_id);
            entry.asked_peers.insert(peer_id);
            (entry.map.is_complete(), None, false)
        };
        if let Some(sample_ms) = rtt_sample {
            self.record_peer_rtt(peer_id, sample_ms);
        }

        if is_complete {
            let Some(mut completed) = self.pending_tx_sets.remove(&hash) else {
                return Ok(None);
            };
            self.have_set_peers.remove(&hash);
            completed.map.set_immutable();
            if completed.map.root_hash256() != hash {
                debug!(%hash, "acquired TxSet root hash mismatch");
                return Ok(None);
            }
            let tx_set = TxSet::from_shamap(completed.map)?;
            ledger_mgr.insert_tx_set(tx_set.clone());
            return Ok(Some(CompletedSync::TxSet(tx_set)));
        }

        if is_duplicate_hedge {
            return Ok(None);
        }

        self.send_tx_set_requests(hash, now_ms, overlay).await;
        Ok(None)
    }

    fn expire_stalled_slots(&mut self, now_ms: u64) {
        let expired_base: Vec<(PeerId, u64)> = self
            .base_slots
            .iter()
            .filter_map(|(&peer, slot)| {
                let elapsed = now_ms.saturating_sub(slot.sent_ms);
                let timeout = self.peer_model.slot_timeout_ms(peer, slot.kind.stall_ms());
                (slot.state == PeerSlotState::Sent && elapsed >= timeout).then_some((peer, elapsed))
            })
            .collect();
        for (peer, elapsed) in expired_base {
            self.base_slots.remove(&peer);
            self.stalled_peers.insert(peer, now_ms);
            self.peer_model.record_timeout(peer, elapsed, false, now_ms);
            self.peer_slot_timeouts_total = self.peer_slot_timeouts_total.saturating_add(1);
        }

        let expired: Vec<(PeerId, PeerSlotKind, Hash256, u64)> = self
            .peer_slots
            .iter()
            .filter_map(|(&peer, slot)| {
                let elapsed = now_ms.saturating_sub(slot.sent_ms);
                let timeout = self.peer_model.slot_timeout_ms(peer, slot.kind.stall_ms());
                if slot.state == PeerSlotState::Sent && elapsed >= timeout {
                    Some((peer, slot.kind, slot.hash, elapsed))
                } else {
                    None
                }
            })
            .collect();
        for (peer, kind, hash, elapsed) in expired {
            self.peer_slots.remove(&peer);
            self.stalled_peers.insert(peer, now_ms);
            let is_backfill = self
                .pending_ledgers
                .get(&hash)
                .is_some_and(|e| e.is_backfill);
            self.peer_model
                .record_timeout(peer, elapsed, is_backfill, now_ms);
            self.peer_slot_timeouts_total = self.peer_slot_timeouts_total.saturating_add(1);
            if let PeerSlotKind::Nodes { acq, batch, .. } = kind {
                self.release_batch_if_unowned(acq, batch);
            }
        }
        self.stalled_peers
            .retain(|_, &mut stalled_at| now_ms.saturating_sub(stalled_at) < STALLED_PEER_DECAY_MS);
    }

    /// Drops any pending sync acquisition for `hash` once the ledger is already available
    /// locally (e.g. closed by our own off-loop `CloseLedger`), aborting any in-flight
    /// coordinator work so locally closed live ledgers never preempt historical backfill
    /// or stall waiting on peers.
    pub fn on_ledger_locally_available(&mut self, hash: Hash256) {
        let Some(entry) = self.pending_ledgers.remove(&hash) else {
            return;
        };
        if let LedgerSyncStage::Active { acq, .. } = entry.stage {
            self.clear_slots_for_acq(acq);
            self.fetch.submit_control(Command::Abort { acq });
        }
    }

    /// Prunes any pending ledger acquisitions that have already become available locally
    /// in `ledger_mgr` before running preemption or promotion logic.
    fn prune_locally_available(&mut self, ledger_mgr: &LedgerManager) {
        let already_have: Vec<Hash256> = self
            .pending_ledgers
            .keys()
            .copied()
            .filter(|h| ledger_mgr.has_executable_ledger(h))
            .collect();
        for hash in already_have {
            self.on_ledger_locally_available(hash);
        }
    }

    /// Re-sends requests for any stalled in-flight ledger or `TxSet` acquisitions.
    pub async fn poll_retries(
        &mut self,
        now_ms: u64,
        ledger_mgr: &LedgerManager,
        overlay: &OverlayHandle,
    ) {
        self.prune_locally_available(ledger_mgr);
        self.expire_stalled_slots(now_ms);
        self.preempt_stalled_active(now_ms);

        // Drop exhausted AwaitingBase entries; never evict HeaderOnly or AwaitingStorage
        // just for waiting in line.
        let mut aborted_acqs = Vec::new();
        self.pending_ledgers.retain(|_, p| match &p.stage {
            LedgerSyncStage::AwaitingBase => p.attempts < SYNC_MAX_ATTEMPTS,
            LedgerSyncStage::Active { acq, .. } => {
                if p.attempts >= SYNC_MAX_ATTEMPTS {
                    aborted_acqs.push(*acq);
                    false
                } else {
                    true
                }
            }
            LedgerSyncStage::HeaderOnly { .. } | LedgerSyncStage::AwaitingStorage => true,
        });
        for acq in aborted_acqs {
            self.clear_slots_for_acq(acq);
            self.fetch.submit_control(Command::Abort { acq });
        }

        self.pending_tx_sets
            .retain(|_, p| p.attempts < SYNC_MAX_ATTEMPTS);

        if self.resident_tree_count() < MAX_RESIDENT_SYNC_TREES {
            self.promote_next_header(now_ms, ledger_mgr, overlay).await;
        }

        self.dispatch_active_asks(now_ms, overlay).await;

        if let Some((seq, started_ms)) = self.pending_ledgers.values().find_map(|p| {
            if let LedgerSyncStage::Active {
                header, started_ms, ..
            } = &p.stage
            {
                Some((header.ledger_seq, *started_ms))
            } else {
                None
            }
        }) {
            if self.last_progress_log_ms == 0 {
                self.last_progress_log_ms = started_ms.min(now_ms);
                self.last_progress_log_nodes = self.nodes_applied_total;
            }
            let dt_ms = now_ms.saturating_sub(self.last_progress_log_ms);
            if dt_ms >= SYNC_PROGRESS_LOG_INTERVAL_MS {
                let delta_nodes = self
                    .nodes_applied_total
                    .saturating_sub(self.last_progress_log_nodes);
                let rate_per_s = delta_nodes.saturating_mul(1_000) / dt_ms.max(1);
                let mut slots_sent = 0usize;
                let mut slots_applying = 0usize;
                for slot in self.peer_slots.values().chain(self.base_slots.values()) {
                    match slot.state {
                        PeerSlotState::Sent => slots_sent += 1,
                        PeerSlotState::Applying => slots_applying += 1,
                    }
                }
                let peers = self.peer_versions.len();
                let elapsed_s = now_ms.saturating_sub(started_ms) / 1_000;
                info!(
                    seq,
                    nodes_applied = self.nodes_applied_total,
                    rate_per_s,
                    slots_sent,
                    slots_applying,
                    peers,
                    elapsed_s,
                    "syncing ledger progress"
                );
                self.last_progress_log_ms = now_ms;
                self.last_progress_log_nodes = self.nodes_applied_total;
            }
        }

        let mut stalled_bases: Vec<(bool, Hash256)> = self
            .pending_ledgers
            .iter()
            .filter_map(|(&h, p)| {
                if !matches!(p.stage, LedgerSyncStage::AwaitingBase) {
                    return None;
                }
                let elapsed = now_ms.saturating_sub(p.last_request_ms);
                let in_flight_for_hash = self
                    .base_slots
                    .values()
                    .filter(|s| s.state == PeerSlotState::Sent && s.hash == h)
                    .count();
                let should_hedge = elapsed >= SYNC_BASE_HEDGE_MS && in_flight_for_hash < 2;
                if elapsed >= SYNC_RETRY_INTERVAL_MS || should_hedge {
                    Some((p.is_backfill, h))
                } else {
                    None
                }
            })
            .collect();
        // Live consensus header fetches go before historical backfill.
        stalled_bases.sort_by_key(|&(is_backfill, _)| is_backfill);
        for (_, hash) in stalled_bases {
            self.send_base_request(hash, now_ms, overlay).await;
        }

        let stalled_sets: Vec<Hash256> = self
            .pending_tx_sets
            .iter()
            .filter_map(|(&h, p)| {
                if now_ms.saturating_sub(p.last_request_ms) >= TX_SET_HEDGE_INTERVAL_MS {
                    Some(h)
                } else {
                    None
                }
            })
            .collect();
        for hash in stalled_sets {
            self.send_tx_set_requests(hash, now_ms, overlay).await;
        }
    }

    async fn send_tx_set_requests(&mut self, hash: Hash256, now_ms: u64, overlay: &OverlayHandle) {
        let peers = overlay.peers().await;
        if peers.is_empty() {
            return;
        }
        let connected: HashSet<PeerId> = peers.iter().map(|p| p.id).collect();
        let peer_ranks: HashMap<PeerId, (bool, bool, u64)> = peers
            .iter()
            .map(|p| {
                let stalled = self.stalled_peers.contains_key(&p.id);
                let unknown_seq =
                    !self.peer_ledger_seqs.contains_key(&p.id) && p.ledger_seq.is_none();
                (p.id, (stalled, unknown_seq, self.effective_peer_rtt_ms(p)))
            })
            .collect();
        let (frontier_gen, _replicate_small, dispatches) = {
            let Some(entry) = self.pending_tx_sets.get_mut(&hash) else {
                return;
            };
            let missing = entry
                .map
                .missing_nodes(SYNC_MAX_MISSING_BATCH * TX_SET_MAX_PARALLEL_PEERS);
            if missing.is_empty() {
                return;
            }
            let node_ids: Vec<[u8; 33]> =
                missing.into_iter().map(|(id, _)| id.to_bytes()).collect();
            entry.last_request_ms = now_ms;
            let attempt = entry.attempts as usize;
            entry.attempts = entry.attempts.saturating_add(1);
            entry.have_peers.retain(|p| connected.contains(p));
            entry.hint_peers.retain(|p| connected.contains(p));

            // Small frontier (root or final 2-16 missing leaves): hedge immediately across
            // the 2 lowest-RTT eligible peers (preferring `TMHaveSet` announcers, then
            // proposal-hinted peers, then converged active peers) so one slow/missing peer
            // does not stall Establish into `MovedOn`.
            // Larger frontier (medium/large 200-600 tx sets): shard missing nodes across up to
            // `TX_SET_MAX_PARALLEL_PEERS` fastest converged peers concurrently.
            let replicate_small = node_ids.len() <= 16;
            let desired_peers = if replicate_small {
                2
            } else {
                (node_ids.len() / 16).clamp(2, TX_SET_MAX_PARALLEL_PEERS)
            };

            let mut have_by_rtt = entry.have_peers.clone();
            have_by_rtt.sort_by_key(|id| peer_ranks.get(id).copied().unwrap_or((false, true, 120)));
            let mut hints_by_rtt = entry.hint_peers.clone();
            hints_by_rtt
                .sort_by_key(|id| peer_ranks.get(id).copied().unwrap_or((false, true, 120)));
            let mut all_by_rtt: Vec<PeerId> = peers.iter().map(|p| p.id).collect();
            all_by_rtt.sort_by_key(|id| peer_ranks.get(id).copied().unwrap_or((false, true, 120)));

            let mut ordered_candidates: Vec<PeerId> = Vec::with_capacity(peers.len());
            for id in have_by_rtt
                .into_iter()
                .chain(hints_by_rtt)
                .chain(all_by_rtt.iter().copied())
            {
                if !ordered_candidates.contains(&id) {
                    ordered_candidates.push(id);
                }
            }

            let mut chosen: Vec<PeerId> = ordered_candidates
                .iter()
                .copied()
                .filter(|p| !entry.failed_peers.contains(p) && !entry.asked_peers.contains(p))
                .take(desired_peers)
                .collect();

            if chosen.is_empty() {
                entry.asked_peers.clear();
                let eligible: Vec<PeerId> = ordered_candidates
                    .iter()
                    .copied()
                    .filter(|p| !entry.failed_peers.contains(p))
                    .collect();
                let pool = if eligible.is_empty() {
                    entry.failed_peers.clear();
                    &all_by_rtt
                } else {
                    &eligible
                };
                if !pool.is_empty() {
                    let count = desired_peers.min(pool.len());
                    for i in 0..count {
                        chosen.push(pool[(attempt + i) % pool.len()]);
                    }
                }
            }

            if chosen.is_empty() {
                return;
            }

            let mut out = Vec::with_capacity(chosen.len());
            if replicate_small {
                for peer in chosen {
                    entry.asked_peers.insert(peer);
                    out.push((peer, node_ids.clone()));
                }
            } else {
                let chunk_size = node_ids
                    .len()
                    .div_ceil(chosen.len())
                    .min(SYNC_MAX_MISSING_BATCH);
                for (peer, chunk) in chosen.into_iter().zip(node_ids.chunks(chunk_size)) {
                    entry.asked_peers.insert(peer);
                    out.push((peer, chunk.to_vec()));
                }
            }
            (entry.frontier_gen, replicate_small, out)
        };

        for (target_peer, node_ids) in dispatches {
            let cookie = self.alloc_cookie();
            let req = TMGetLedger {
                itype: TMLedgerInfoType::LiTsCandidate,
                ltype: None,
                ledger_hash: Some(hash),
                ledger_seq: None,
                node_ids,
                request_cookie: Some(u64::from(cookie)),
                query_type: None,
                query_depth: Some(3),
            };
            if overlay.request_ledger(target_peer, req).await.is_ok() {
                self.sent_get_ledger_count = self.sent_get_ledger_count.saturating_add(1);
                if let Some(entry) = self.pending_tx_sets.get_mut(&hash) {
                    while entry.in_flight_requests.len() >= MAX_TX_SET_IN_FLIGHT_REQUESTS {
                        let Some(oldest) = entry
                            .in_flight_requests
                            .iter()
                            .min_by_key(|(_, r)| (r.frontier_gen, r.sent_ms))
                            .map(|(&c, _)| c)
                        else {
                            break;
                        };
                        entry.in_flight_requests.remove(&oldest);
                    }
                    entry.in_flight_requests.insert(
                        cookie,
                        TxSetInFlight {
                            peer: target_peer,
                            sent_ms: now_ms,
                            frontier_gen,
                        },
                    );
                }
            } else if let Some(entry) = self.pending_tx_sets.get_mut(&hash) {
                entry.asked_peers.remove(&target_peer);
            }
        }
    }

    /// Orders free peers for either the fast `LiBase` header lane (`base_lane = true`) or the
    /// bulk `LiAsNode`/`LiTxNode` lane (`base_lane = false`), ranking responsive, seq-covering,
    /// lowest-RTT peers first and skipping backed-off peers while any healthy peer exists.
    fn ordered_free_peers(
        &mut self,
        peers: &[xrpl_overlay::PeerInfo],
        min_seq: Option<u32>,
        base_lane: bool,
        is_backfill: bool,
        now_ms: u64,
    ) -> Vec<PeerId> {
        let peer_meta: HashMap<PeerId, (Option<u32>, u64)> = peers
            .iter()
            .map(|p| {
                let seq = self.peer_ledger_seqs.get(&p.id).copied().or(p.ledger_seq);
                (p.id, (seq, self.effective_peer_rtt_ms(p)))
            })
            .collect();
        let occupied = if base_lane {
            &self.base_slots
        } else {
            &self.peer_slots
        };
        let mut free: Vec<PeerId> = peers
            .iter()
            .map(|p| p.id)
            .filter(|id| !occupied.contains_key(id))
            .collect();
        if free.is_empty() {
            return free;
        }
        // Avoid dispatching fresh work to stalled/backed-off peers whenever at least one
        // healthy peer is connected (even if busy); fall back if all peers are backed off.
        if peers.iter().any(|p| !self.is_peer_backed_off(p.id, now_ms)) {
            free.retain(|id| !self.is_peer_backed_off(*id, now_ms));
            if free.is_empty() {
                return free;
            }
        }
        // Rotate first to break ties fairly among peers with equal score, then sort by
        // descending contextual-bandit UCB score (combining RTT, useful-node ratio,
        // timeout rate, sequence lag, backfill history, and exploration bonus).
        let rot = self.next_peer_cursor % free.len();
        free.rotate_left(rot);
        free.sort_by(|a, b| {
            let score_of = |id: &PeerId| {
                let stalled = self.is_peer_backed_off(*id, now_ms);
                let (peer_seq, rtt) = peer_meta.get(id).copied().unwrap_or((None, 120));
                let seq_lag = match (min_seq, peer_seq) {
                    (Some(req), Some(have)) if have >= req => 0.0,
                    (None, Some(_)) => 0.0,
                    (_, None) => 0.5,
                    (Some(_), Some(_)) => 1.0,
                };
                self.peer_model.score(
                    *id,
                    PeerContext {
                        overlay_rtt_ms: rtt,
                        seq_lag,
                        is_backfill,
                        stalled,
                    },
                )
            };
            score_of(b).total_cmp(&score_of(a))
        });
        free
    }

    /// Sends one `LiBase` header request for `hash` on the dedicated fast `base_slots` lane.
    async fn send_base_request(&mut self, hash: Hash256, now_ms: u64, overlay: &OverlayHandle) {
        self.expire_stalled_slots(now_ms);
        let peers = overlay.peers().await;
        if peers.is_empty() {
            return;
        }

        let (ledger_seq, is_backfill) = match self.pending_ledgers.get(&hash) {
            Some(entry) if matches!(entry.stage, LedgerSyncStage::AwaitingBase) => {
                (entry.ledger_seq, entry.is_backfill)
            }
            _ => return,
        };

        let ordered = self.ordered_free_peers(&peers, ledger_seq, true, is_backfill, now_ms);
        let Some(&target_peer) = ordered.first() else {
            return;
        };
        self.next_peer_cursor = self.next_peer_cursor.wrapping_add(1);
        let cookie = self.alloc_cookie();
        let req = TMGetLedger {
            itype: TMLedgerInfoType::LiBase,
            ltype: Some(TMLedgerType::LtClosed),
            ledger_hash: Some(hash),
            ledger_seq,
            node_ids: Vec::new(),
            request_cookie: Some(u64::from(cookie)),
            query_type: None,
            query_depth: None,
        };
        if overlay.request_ledger(target_peer, req).await.is_ok() {
            self.base_slots.insert(
                target_peer,
                PeerSlot {
                    request: cookie,
                    hash,
                    kind: PeerSlotKind::Base,
                    sent_ms: now_ms,
                    state: PeerSlotState::Sent,
                },
            );
            if let Some(entry) = self.pending_ledgers.get_mut(&hash) {
                entry.last_request_ms = now_ms;
                entry.attempts = entry.attempts.saturating_add(1);
            }
            self.sent_get_ledger_count = self.sent_get_ledger_count.saturating_add(1);
        }
    }

    /// Hedges slow unanswered `LiAsNode`/`LiTxNode` batches for `acq` onto idle healthy
    /// peers so a single stalled peer cannot drag ledger acquisition to `SYNC_FETCH_STALL_MS`.
    #[allow(clippy::too_many_arguments)]
    async fn hedge_slow_node_slots(
        &mut self,
        hash: Hash256,
        acq: u64,
        seq: u32,
        has_state_base: bool,
        free_peers: &[PeerId],
        now_ms: u64,
        overlay: &OverlayHandle,
    ) -> bool {
        let mut candidates: Vec<(u64, u64, MapKind)> = self
            .peer_slots
            .iter()
            .filter_map(|(&peer, slot)| {
                if slot.state != PeerSlotState::Sent {
                    return None;
                }
                let PeerSlotKind::Nodes {
                    acq: slot_acq,
                    batch,
                    map,
                } = slot.kind
                else {
                    return None;
                };
                if slot_acq != acq || self.hedged_batches.contains(&(acq, batch)) {
                    return None;
                }
                let elapsed = now_ms.saturating_sub(slot.sent_ms);
                let delay = self.peer_model.hedge_delay_ms(peer, SYNC_NODE_HEDGE_MS);
                (elapsed >= delay && self.in_flight_batch_ids.contains_key(&(acq, batch)))
                    .then_some((slot.sent_ms, batch, map))
            })
            .collect();
        if candidates.is_empty() {
            return false;
        }
        candidates.sort_by_key(|&(sent_ms, _, _)| sent_ms);

        let mut sent_any = false;
        let eligible_peers: Vec<PeerId> = free_peers
            .iter()
            .copied()
            .filter(|p| !self.peer_slots.contains_key(p) && !self.is_peer_backed_off(*p, now_ms))
            .collect();
        let mut peer_iter = eligible_peers.into_iter();
        for (_, batch, map) in candidates {
            let Some(hedge_peer) = peer_iter.next() else {
                break;
            };
            let Some(node_ids) = self.in_flight_batch_ids.get(&(acq, batch)).cloned() else {
                continue;
            };
            let cookie = self.alloc_cookie();
            let itype = match map {
                MapKind::State => TMLedgerInfoType::LiAsNode,
                MapKind::Tx => TMLedgerInfoType::LiTxNode,
            };
            let query_depth = match map {
                MapKind::State if has_state_base => delta_fetch_depth(node_ids.len()),
                MapKind::State | MapKind::Tx => adaptive_fetch_depth(node_ids.len()),
            };
            let req = TMGetLedger {
                itype,
                ltype: Some(TMLedgerType::LtClosed),
                ledger_hash: Some(hash),
                ledger_seq: Some(seq),
                node_ids,
                request_cookie: Some(u64::from(cookie)),
                query_type: None,
                query_depth: Some(query_depth),
            };
            if overlay.request_ledger(hedge_peer, req).await.is_ok() {
                self.hedged_batches.insert((acq, batch));
                self.peer_slots.insert(
                    hedge_peer,
                    PeerSlot {
                        request: cookie,
                        hash,
                        kind: PeerSlotKind::Nodes { acq, batch, map },
                        sent_ms: now_ms,
                        state: PeerSlotState::Sent,
                    },
                );
                self.sent_get_ledger_count = self.sent_get_ledger_count.saturating_add(1);
                sent_any = true;
            }
        }
        sent_any
    }

    /// Dispatches queued coordinator [`AskBatch`]es to globally-free peers,
    /// respecting the 1-request-per-peer global slot limit.
    async fn dispatch_active_asks(&mut self, now_ms: u64, overlay: &OverlayHandle) {
        self.expire_stalled_slots(now_ms);
        let peers = overlay.peers().await;
        if peers.is_empty() {
            return;
        }

        let Some((hash, acq, seq, has_state_base, is_backfill)) =
            self.pending_ledgers.iter().find_map(|(&h, entry)| {
                if let LedgerSyncStage::Active {
                    acq,
                    header,
                    has_state_base,
                    ..
                } = &entry.stage
                {
                    Some((
                        h,
                        *acq,
                        header.ledger_seq,
                        *has_state_base,
                        entry.is_backfill,
                    ))
                } else {
                    None
                }
            })
        else {
            return;
        };

        let mut free_peers = self.ordered_free_peers(&peers, Some(seq), false, is_backfill, now_ms);
        if let Some(pruned) = self.no_ledger_peers.get(&acq) {
            if free_peers.iter().any(|p| !pruned.contains(p)) {
                free_peers.retain(|p| !pruned.contains(p));
            }
        }
        if free_peers.is_empty() {
            return;
        }

        let mut sent_any = false;
        for peer in &free_peers {
            let batch =
                self.pending_ledgers
                    .get_mut(&hash)
                    .and_then(|entry| match &mut entry.stage {
                        LedgerSyncStage::Active { queued_batches, .. } => {
                            queued_batches.pop_front()
                        }
                        _ => None,
                    });
            let Some(batch) = batch else {
                break;
            };
            self.next_peer_cursor = self.next_peer_cursor.wrapping_add(1);
            let cookie = self.alloc_cookie();
            let itype = match batch.map {
                MapKind::State => TMLedgerInfoType::LiAsNode,
                MapKind::Tx => TMLedgerInfoType::LiTxNode,
            };
            let query_depth = match batch.map {
                MapKind::State if has_state_base => delta_fetch_depth(batch.ids.len()),
                MapKind::State | MapKind::Tx => adaptive_fetch_depth(batch.ids.len()),
            };
            let req = TMGetLedger {
                itype,
                ltype: Some(TMLedgerType::LtClosed),
                ledger_hash: Some(hash),
                ledger_seq: Some(seq),
                node_ids: batch.ids.clone(),
                request_cookie: Some(u64::from(cookie)),
                query_type: None,
                query_depth: Some(query_depth),
            };
            if overlay.request_ledger(*peer, req).await.is_ok() {
                self.in_flight_batch_ids.insert((acq, batch.id), batch.ids);
                self.peer_slots.insert(
                    *peer,
                    PeerSlot {
                        request: cookie,
                        hash,
                        kind: PeerSlotKind::Nodes {
                            acq,
                            batch: batch.id,
                            map: batch.map,
                        },
                        sent_ms: now_ms,
                        state: PeerSlotState::Sent,
                    },
                );
                if let Some(entry) = self.pending_ledgers.get_mut(&hash) {
                    entry.last_request_ms = now_ms;
                }
                self.sent_get_ledger_count = self.sent_get_ledger_count.saturating_add(1);
                sent_any = true;
            } else {
                // Put the batch back at the front so another peer can take it.
                if let Some(entry) = self.pending_ledgers.get_mut(&hash) {
                    if let LedgerSyncStage::Active { queued_batches, .. } = &mut entry.stage {
                        queued_batches.push_front(batch);
                    }
                }
            }
        }

        let queue_empty = self
            .pending_ledgers
            .get(&hash)
            .is_some_and(|entry| matches!(&entry.stage, LedgerSyncStage::Active { queued_batches, .. } if queued_batches.is_empty()));
        if queue_empty {
            sent_any |= self
                .hedge_slow_node_slots(hash, acq, seq, has_state_base, &free_peers, now_ms, overlay)
                .await;
        }

        // If peers are still idle and no batches are queued, ask the coordinator for more.
        let still_free = peers.iter().any(|p| !self.peer_slots.contains_key(&p.id));
        if still_free && queue_empty && !sent_any {
            let _ = self.fetch.try_submit(Command::Want {
                acq,
                window: peers.len().max(1),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_consensus::{CloseLedgerRequest, LedgerExecutor};
    use xrpl_crypto::{KeyType, Seed};
    use xrpl_overlay::{OverlayConfig, OverlayManager};
    use xrpl_tx_engine::{FeeSettings, ReadView};

    #[tokio::test]
    async fn backfill_missing_ancestors_schedules_skipped_gap_and_walks_local_chain() {
        let mut src = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("src genesis");
        let mut headers = vec![src.lcl_snapshot().unwrap().header];
        for seq in 2..=5u32 {
            let req = CloseLedgerRequest {
                parent_header: headers.last().unwrap().clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 100 + seq * 10,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            let hdr = src.close_ledger(&req).unwrap();
            headers.push(hdr);
        }

        let mut dst = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("dst genesis");
        let s5 = src.get_snapshot(&headers[4].hash256()).unwrap().unwrap();
        let before = dst.lcl();
        dst.store_acquired_ledger(s5.header.clone(), s5.state_map, s5.tx_map)
            .unwrap();
        assert_eq!(dst.lcl(), before, "fetch alone must not change LCL");
        assert_eq!(dst.new_open_view().unwrap().seq(), before.0 + 1);
        assert!(dst.get_snapshot_by_seq(5).unwrap().is_none());
        assert!(
            !dst.get_snapshot(&s5.header.hash256())
                .unwrap()
                .unwrap()
                .header
                .validated
        );
        dst.mark_validated(s5.header.hash256(), 5).unwrap();
        assert_eq!(dst.lcl(), (5, s5.header.hash256()));
        assert!(
            dst.get_snapshot_by_seq(5)
                .unwrap()
                .unwrap()
                .header
                .validated
        );
        assert_eq!(dst.new_open_view().unwrap().seq(), 6);

        let (pk, sk) = Seed::from_passphrase("sync-unit-node")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (overlay, _rx) =
            OverlayManager::start(OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap()))
                .await
                .unwrap();

        let mut sync = SyncEngine::new();
        sync.backfill_missing_ancestors(&s5.header, 100, &dst, &overlay)
            .await;
        let h4 = headers[3].hash256();
        assert!(sync.pending_ledgers.contains_key(&h4));
        assert_eq!(sync.pending_ledgers.get(&h4).unwrap().ledger_seq, Some(4));

        // Now store ledger 4 locally while ledger 3 is still missing; walking backward from 5
        // must skip local ledger 4 and schedule missing ancestor 3.
        sync.pending_ledgers.clear();
        let s4 = src.get_snapshot(&h4).unwrap().unwrap();
        dst.store_acquired_ledger(s4.header, s4.state_map, s4.tx_map)
            .unwrap();
        sync.backfill_missing_ancestors(&s5.header, 200, &dst, &overlay)
            .await;
        let h3 = headers[2].hash256();
        assert!(sync.pending_ledgers.contains_key(&h3));
        assert_eq!(sync.pending_ledgers.get(&h3).unwrap().ledger_seq, Some(3));

        overlay.shutdown().await;
    }

    #[tokio::test]
    async fn backfill_missing_ancestors_walks_past_256_local_ledgers_to_find_older_gap() {
        let mut src = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("src genesis");
        let mut headers = vec![src.lcl_snapshot().unwrap().header];
        for seq in 2..=265u32 {
            let req = CloseLedgerRequest {
                parent_header: headers.last().unwrap().clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 100 + seq * 10,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            let hdr = src.close_ledger(&req).unwrap();
            headers.push(hdr);
        }

        // Leave seq 3 missing while storing seq 4..=265 locally (262 contiguous local ancestors).
        let mut dst = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("dst genesis");
        for hdr in &headers[3..] {
            let snap = src.get_snapshot(&hdr.hash256()).unwrap().unwrap();
            dst.store_acquired_ledger(snap.header, snap.state_map, snap.tx_map)
                .unwrap();
        }
        let tip = headers.last().unwrap();
        dst.switch_lcl(tip.hash256(), tip.ledger_seq);

        let (pk, sk) = Seed::from_passphrase("sync-deep-backfill")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (overlay, _rx) =
            OverlayManager::start(OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap()))
                .await
                .unwrap();

        let mut sync = SyncEngine::new();
        sync.backfill_missing_ancestors(tip, 100, &dst, &overlay)
            .await;
        let h3 = headers[2].hash256();
        assert!(sync.pending_ledgers.contains_key(&h3));
        assert_eq!(sync.pending_ledgers.get(&h3).unwrap().ledger_seq, Some(3));

        overlay.shutdown().await;
    }

    #[tokio::test]
    async fn multi_shard_reply_keeps_peer_slot_until_last_shard_acks() {
        use std::sync::{Arc, Mutex};
        use std::time::Duration;
        use xrpl_shamap::{SHAMapKind, SHAMapNodeID};

        // Build a complete state tree with leaves under two distinct root branches (0x0* and 0x1*).
        let mut state_map = SHAMap::new(SHAMapKind::State);
        for branch in [0x00u8, 0x10u8] {
            for i in 0..4u8 {
                let mut key = [0u8; 32];
                key[0] = branch;
                key[1] = i;
                state_map.insert(key, vec![branch, i, 0xAA, 0xBB]).unwrap();
            }
        }
        state_map.set_immutable();
        let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        tx_map.set_immutable();

        let mut header = LedgerHeader {
            ledger_seq: 42,
            drops: 100_000_000_000,
            parent_hash: [7u8; 32],
            tx_hash: tx_map.root_hash(),
            account_hash: state_map.root_hash(),
            parent_close_time: 100,
            close_time: 110,
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            validated: false,
            accepted: true,
        };
        header.update_hash();
        let hash = header.hash256();

        // Gate shard branch 1 behind a channel so shard 0 finishes while shard 1 is still applying.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<u8>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let entered_tx = Arc::new(Mutex::new(entered_tx));
        let probe = Arc::new(move |map: MapKind, branch: u8| {
            if map == MapKind::State {
                let _ = entered_tx.lock().unwrap().send(branch);
                if branch == 1 {
                    let _ = release_rx.lock().unwrap().recv();
                }
            }
        });

        let mut sync = SyncEngine::with_fetch_options(&FetchOptions {
            workers: Some(4),
            before_apply: Some(probe),
        });
        let mut dst = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("dst genesis");
        let (pk, sk) = Seed::from_passphrase("multi-shard-test")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (overlay, _rx) =
            OverlayManager::start(OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap()))
                .await
                .unwrap();

        let peer = PeerId(11);
        sync.start_acquire_ledger(hash, Some(42), 100, &dst, &overlay)
            .await;

        // Deliver LiBase with state root so coordinator detaches branches 0 and 1.
        let base_cookie = sync.alloc_cookie();
        sync.base_slots.insert(
            peer,
            PeerSlot {
                request: base_cookie,
                hash,
                kind: PeerSlotKind::Base,
                sent_ms: 100,
                state: PeerSlotState::Sent,
            },
        );
        let base_reply = TMLedgerData::from_ledger_base(
            &header,
            Some(&state_map),
            Some(&tx_map),
            Some(base_cookie),
        )
        .unwrap();
        sync.handle_ledger_data(peer, base_reply, 110, &mut dst, &overlay)
            .await
            .unwrap();
        assert_eq!(sync.resident_tree_count(), 1);

        // Wait for coordinator to emit the first AskBatch covering both branches 0 and 1.
        let batch = loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), sync.next_fetch_event())
                .await
                .expect("timed out waiting for AskBatch")
                .expect("coordinator closed");
            if let FetchEvent::Asks { acq, mut batches } = ev {
                assert!(!batches.is_empty());
                let batch = batches.remove(0);
                // Record a real Sent slot for `peer` matching this batch.
                let cookie = sync.alloc_cookie();
                sync.peer_slots.insert(
                    peer,
                    PeerSlot {
                        request: cookie,
                        hash,
                        kind: PeerSlotKind::Nodes {
                            acq,
                            batch: batch.id,
                            map: batch.map,
                        },
                        sent_ms: 120,
                        state: PeerSlotState::Sent,
                    },
                );
                break (cookie, batch);
            }
        };
        let (cookie, ask) = batch;

        // Build one TMLedgerData reply spanning BOTH root branches 0 (0x0*) and 1 (0x1*).
        let mut branch0_key = [0u8; 32];
        branch0_key[0] = 0x00;
        let mut branch1_key = [0u8; 32];
        branch1_key[0] = 0x10;
        let asked_ids = vec![
            SHAMapNodeID::new(1, branch0_key).unwrap(),
            SHAMapNodeID::new(1, branch1_key).unwrap(),
        ];
        let node_reply = TMLedgerData::from_shamap_nodes(
            hash,
            header.ledger_seq,
            TMLedgerInfoType::LiAsNode,
            &state_map,
            &asked_ids,
            2,
            true,
        )
        .unwrap()
        .with_request_cookie(Some(cookie));
        let _ = ask;

        // Hand the reply to SyncEngine (receive -> coordinator).
        sync.handle_ledger_data(peer, node_reply, 130, &mut dst, &overlay)
            .await
            .unwrap();

        // Wait until both shards have entered apply (branch 0 finishes; branch 1 is blocked).
        let mut seen = HashSet::new();
        while seen.len() < 2 {
            let b = entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("expected both shards to start apply");
            seen.insert(b);
        }

        // While branch 1 is still blocked, the peer slot MUST stay occupied in Applying state
        // and no ReplyAcked may arrive yet.
        assert_eq!(
            sync.peer_slots.get(&peer).map(|s| s.state),
            Some(PeerSlotState::Applying),
            "peer slot must stay occupied until the last shard acknowledges"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(80), sync.next_fetch_event())
                .await
                .is_err(),
            "ReplyAcked must not fire before the last shard finishes"
        );

        // Release branch 1 and wait for ReplyAcked.
        release_tx.send(()).unwrap();
        let ack = tokio::time::timeout(Duration::from_secs(2), sync.next_fetch_event())
            .await
            .expect("timed out waiting for ReplyAcked")
            .expect("coordinator closed");
        match &ack {
            FetchEvent::ReplyAcked {
                peer: ack_peer,
                request,
                applied,
                ..
            } => {
                assert_eq!(*ack_peer, peer);
                assert_eq!(*request, cookie);
                assert!(*applied > 0);
            }
            other => panic!(
                "expected ReplyAcked, got {:?}",
                std::mem::discriminant(other)
            ),
        }

        // Feed ReplyAcked back into SyncEngine: only NOW should the peer slot clear.
        sync.handle_fetch_event(ack, 140, &dst, &overlay).await;
        assert!(
            !sync.peer_slots.contains_key(&peer),
            "peer slot should clear once the last shard acknowledges"
        );

        overlay.shutdown().await;
    }

    #[tokio::test]
    async fn stale_replies_and_acks_do_not_clear_newer_peer_slot() {
        let mut sync = SyncEngine::new();
        let mut dst = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("dst genesis");
        let (pk, sk) = Seed::from_passphrase("stale-ack-test")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (overlay, _rx) =
            OverlayManager::start(OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap()))
                .await
                .unwrap();

        let peer = PeerId(7);
        let newer_hash = Hash256([0x22; 32]);
        let older_hash = Hash256([0x11; 32]);
        sync.peer_slots.insert(
            peer,
            PeerSlot {
                request: 20,
                hash: newer_hash,
                kind: PeerSlotKind::Nodes {
                    acq: 2,
                    batch: 5,
                    map: MapKind::State,
                },
                sent_ms: 100,
                state: PeerSlotState::Sent,
            },
        );

        // 1. Stale ReplyAcked from an older acquisition must not clear the newer slot.
        sync.handle_fetch_event(
            FetchEvent::ReplyAcked {
                acq: 1,
                peer,
                request: 10,
                applied: 3,
                unused: 0,
                bad_peer: false,
            },
            110,
            &dst,
            &overlay,
        )
        .await;
        assert_eq!(sync.peer_slots.get(&peer).map(|s| s.request), Some(20));

        // 2. Stale ReplyAcked from the same acquisition with an older request id must not clear it.
        sync.handle_fetch_event(
            FetchEvent::ReplyAcked {
                acq: 2,
                peer,
                request: 19,
                applied: 1,
                unused: 0,
                bad_peer: false,
            },
            115,
            &dst,
            &overlay,
        )
        .await;
        assert_eq!(sync.peer_slots.get(&peer).map(|s| s.request), Some(20));

        // 3. Stale LiAsNode reply with an older cookie must not transition or clear the newer slot.
        let stale_node_reply = TMLedgerData {
            ledger_hash: newer_hash,
            ledger_seq: 10,
            info_type: TMLedgerInfoType::LiAsNode,
            nodes: Vec::new(),
            request_cookie: Some(19),
            error: None,
        };
        sync.handle_ledger_data(peer, stale_node_reply, 120, &mut dst, &overlay)
            .await
            .unwrap();
        assert_eq!(
            sync.peer_slots.get(&peer).map(|s| (s.request, s.state)),
            Some((20, PeerSlotState::Sent))
        );

        // 4. Stale error reply with an older cookie must not clear the newer slot.
        let stale_err = empty_ledger_reply(
            newer_hash,
            10,
            TMLedgerInfoType::LiAsNode,
            Some(19),
            TMReplyError::ReNoNode,
        );
        sync.handle_ledger_data(peer, stale_err, 125, &mut dst, &overlay)
            .await
            .unwrap();
        assert_eq!(sync.peer_slots.get(&peer).map(|s| s.request), Some(20));

        // 5. Stale LiBase reply for an older hash must not clear the newer Nodes slot.
        let stale_base = TMLedgerData {
            ledger_hash: older_hash,
            ledger_seq: 9,
            info_type: TMLedgerInfoType::LiBase,
            nodes: Vec::new(),
            request_cookie: Some(15),
            error: None,
        };
        sync.handle_ledger_data(peer, stale_base, 130, &mut dst, &overlay)
            .await
            .unwrap();
        assert_eq!(sync.peer_slots.get(&peer).map(|s| s.request), Some(20));

        // 6. Matching ReplyAcked clears the slot.
        sync.handle_fetch_event(
            FetchEvent::ReplyAcked {
                acq: 2,
                peer,
                request: 20,
                applied: 2,
                unused: 0,
                bad_peer: false,
            },
            135,
            &dst,
            &overlay,
        )
        .await;
        assert!(!sync.peer_slots.contains_key(&peer));

        overlay.shutdown().await;
    }

    #[tokio::test]
    async fn fifty_seven_request_burst_keeps_single_resident_acquisition_and_one_slot_per_peer() {
        use std::time::Duration;

        let mut src = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("src genesis");
        let mut headers = vec![src.lcl_snapshot().unwrap().header];
        for seq in 2..=58u32 {
            let req = CloseLedgerRequest {
                parent_header: headers.last().unwrap().clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 100 + seq * 10,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            let hdr = src.close_ledger(&req).unwrap();
            headers.push(hdr);
        }
        assert_eq!(headers.len(), 58);

        let mut dst = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("dst genesis");
        let (pk_a, sk_a) = Seed::from_passphrase("burst-node-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_b, sk_b) = Seed::from_passphrase("burst-node-b")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (peer_ov, mut peer_rx) = OverlayManager::start(OverlayConfig::new(
            pk_b,
            sk_b,
            "127.0.0.1:0".parse().unwrap(),
        ))
        .await
        .unwrap();
        let peer_addr = peer_ov.local_addr();
        let (overlay, _rx) = OverlayManager::start(OverlayConfig::new(
            pk_a,
            sk_a,
            "127.0.0.1:0".parse().unwrap(),
        ))
        .await
        .unwrap();
        let connected_peer = overlay.connect(peer_addr).await.expect("peer connect");

        let mut sync = SyncEngine::new();
        // Enqueue a 57-ledger burst (seqs 2..=58).
        for hdr in &headers[1..] {
            sync.start_acquire_ledger(hdr.hash256(), Some(hdr.ledger_seq), 100, &dst, &overlay)
                .await;
            // Global 1-request-per-peer cap must hold even across 57 concurrent header fetches.
            assert!(
                sync.peer_slots.len() <= 1,
                "peer had {} global slots during burst",
                sync.peer_slots.len()
            );
        }
        assert_eq!(sync.pending_counts().0, 57);
        assert_eq!(
            sync.sent_get_ledger_count(),
            1,
            "only one LiBase request may be in flight to the single peer"
        );

        // Deliver LiBase headers for all 57 ledgers.
        for hdr in &headers[1..] {
            let snap = src.get_snapshot(&hdr.hash256()).unwrap().unwrap();
            let base_cookie = sync.alloc_cookie();
            sync.base_slots.insert(
                connected_peer,
                PeerSlot {
                    request: base_cookie,
                    hash: hdr.hash256(),
                    kind: PeerSlotKind::Base,
                    sent_ms: 100,
                    state: PeerSlotState::Sent,
                },
            );
            let base = TMLedgerData::from_ledger_base(
                &snap.header,
                Some(&snap.state_map),
                Some(&snap.tx_map),
                Some(base_cookie),
            )
            .unwrap();
            sync.handle_ledger_data(connected_peer, base, 110, &mut dst, &overlay)
                .await
                .unwrap();
            assert_eq!(
                sync.resident_tree_count(),
                1,
                "at most one ledger may hold trees at any time"
            );
        }

        let header_only_count = sync
            .pending_ledgers
            .values()
            .filter(|e| matches!(e.stage, LedgerSyncStage::HeaderOnly { .. }))
            .count();
        assert_eq!(
            header_only_count, 56,
            "all 56 non-active ledgers must remain metadata-only HeaderOnly"
        );

        // Wait for the first active ledger (seq 2, which shares all unchanged state with genesis)
        // to complete off-loop and enter AwaitingStorage.
        let finished = loop {
            let ev = tokio::time::timeout(Duration::from_secs(5), sync.next_fetch_event())
                .await
                .expect("timed out waiting for Finished")
                .expect("coordinator closed");
            if let Some(done) = sync.handle_fetch_event(ev, 120, &dst, &overlay).await {
                break done;
            }
            // If the active ledger asked the peer for any missing delta nodes, serve them.
            if let Some(slot) = sync.peer_slots.get(&connected_peer).cloned() {
                if slot.state == PeerSlotState::Sent {
                    if let PeerSlotKind::Nodes { .. } = slot.kind {
                        while let Ok(Some(ev)) =
                            tokio::time::timeout(Duration::from_millis(50), peer_rx.recv()).await
                        {
                            if let xrpl_overlay::OverlayEvent::Message {
                                peer_id,
                                message: xrpl_overlay::PeerMessage::GetLedger(req),
                                ..
                            } = ev
                            {
                                if req.itype == TMLedgerInfoType::LiBase {
                                    continue;
                                }
                                let reply = sync.build_get_ledger_reply(peer_id, &req, &mut src);
                                sync.handle_ledger_data(
                                    connected_peer,
                                    reply,
                                    125,
                                    &mut dst,
                                    &overlay,
                                )
                                .await
                                .unwrap();
                                break;
                            }
                        }
                    }
                }
            }
        };

        // While in AwaitingStorage, resident_tree_count MUST stay 1 and poll_retries MUST NOT
        // promote a second ledger.
        assert_eq!(sync.resident_tree_count(), 1);
        assert!(matches!(
            sync.pending_ledgers.get(&finished.hash).map(|e| &e.stage),
            Some(LedgerSyncStage::AwaitingStorage)
        ));
        sync.poll_retries(200, &dst, &overlay).await;
        assert_eq!(
            sync.resident_tree_count(),
            1,
            "must not promote a second ledger while first is AwaitingStorage"
        );

        // Store the finished ledger and complete storage: now the highest-seq HeaderOnly (seq 58)
        // is promoted into the single resident slot.
        dst.store_acquired_ledger_with_base(
            finished.header.clone(),
            finished.state_map,
            finished.tx_map,
            finished.base.as_ref(),
        )
        .unwrap();
        sync.complete_storage(finished.hash, Some(&finished.header), 210, &dst, &overlay)
            .await;
        assert_eq!(sync.resident_tree_count(), 1);
        assert!(matches!(
            sync.pending_ledgers
                .get(&headers[57].hash256())
                .map(|e| &e.stage),
            Some(LedgerSyncStage::Active { .. })
        ));
        assert!(dst.resident_snapshots().len() <= 3);

        overlay.shutdown().await;
        peer_ov.shutdown().await;
    }

    #[tokio::test]
    async fn acquired_ledger_persists_with_bonneville_and_restarts_from_validated_tip() {
        use std::time::Duration;
        use xrpl_shamap::SHAMapNodeID;

        let dir = std::env::temp_dir().join(format!(
            "xrpl-sync-restart-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = crate::config::ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;

        // Build a source ledger seq 2 with a distinct state tree (mutated from genesis).
        let mut src = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("src genesis");
        let genesis_hdr = src.lcl_snapshot().unwrap().header;
        let hdr2 = src
            .close_ledger(&CloseLedgerRequest {
                parent_header: genesis_hdr.clone(),
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 200,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .unwrap();
        let hash2 = hdr2.hash256();
        let snap2 = src.get_snapshot(&hash2).unwrap().unwrap();

        let (pk, sk) = Seed::from_passphrase("restart-sync-node")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (overlay, _rx) =
            OverlayManager::start(OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap()))
                .await
                .unwrap();

        {
            let mut dst = LedgerManager::open_or_init(&cfg).expect("open dst");
            let mut sync = SyncEngine::new();
            let peer = PeerId(1);
            sync.start_acquire_ledger(hash2, Some(2), 100, &dst, &overlay)
                .await;

            // Feed LiBase (with state/tx root wire bytes) and drive coordinator to Finished.
            let base_cookie = sync.alloc_cookie();
            sync.base_slots.insert(
                peer,
                PeerSlot {
                    request: base_cookie,
                    hash: hash2,
                    kind: PeerSlotKind::Base,
                    sent_ms: 100,
                    state: PeerSlotState::Sent,
                },
            );
            let base = TMLedgerData::from_ledger_base(
                &snap2.header,
                Some(&snap2.state_map),
                Some(&snap2.tx_map),
                Some(base_cookie),
            )
            .unwrap();
            sync.handle_ledger_data(peer, base, 110, &mut dst, &overlay)
                .await
                .unwrap();

            let finished = loop {
                let ev = tokio::time::timeout(Duration::from_secs(5), sync.next_fetch_event())
                    .await
                    .expect("timed out waiting for coordinator event")
                    .expect("coordinator closed");
                if let FetchEvent::Asks { acq, ref batches } = ev {
                    for batch in batches {
                        let cookie = sync.alloc_cookie();
                        sync.peer_slots.insert(
                            peer,
                            PeerSlot {
                                request: cookie,
                                hash: hash2,
                                kind: PeerSlotKind::Nodes {
                                    acq,
                                    batch: batch.id,
                                    map: batch.map,
                                },
                                sent_ms: 120,
                                state: PeerSlotState::Sent,
                            },
                        );
                        let ids: Vec<SHAMapNodeID> = batch
                            .ids
                            .iter()
                            .map(|b| SHAMapNodeID::from_bytes(b).unwrap())
                            .collect();
                        let (itype, map) = match batch.map {
                            MapKind::State => (TMLedgerInfoType::LiAsNode, &snap2.state_map),
                            MapKind::Tx => (TMLedgerInfoType::LiTxNode, &snap2.tx_map),
                        };
                        let reply =
                            TMLedgerData::from_shamap_nodes(hash2, 2, itype, map, &ids, 2, true)
                                .unwrap()
                                .with_request_cookie(Some(cookie));
                        sync.handle_ledger_data(peer, reply, 125, &mut dst, &overlay)
                            .await
                            .unwrap();
                    }
                    continue;
                }
                if let Some(done) = sync.handle_fetch_event(ev, 130, &dst, &overlay).await {
                    break done;
                }
            };

            assert!(finished.state_map.is_complete());
            assert!(finished.tx_map.is_complete());
            assert_eq!(finished.state_map.root_hash(), hdr2.account_hash);
            assert_eq!(finished.tx_map.root_hash(), hdr2.tx_hash);

            dst.store_acquired_ledger_with_base(
                finished.header.clone(),
                finished.state_map,
                finished.tx_map,
                finished.base.as_ref(),
            )
            .unwrap();
            sync.complete_storage(hash2, Some(&finished.header), 140, &dst, &overlay)
                .await;
            dst.mark_validated(hash2, 2).unwrap();
            assert_eq!(dst.validated(), (2, hash2));
            assert!(dst.resident_snapshots().len() <= 3);
            dst.sync_on_shutdown().unwrap();
        }

        // Restart from disk and verify validated tip, stored state, and bounded snapshots.
        cfg.start_fresh = false;
        let mut reopened = LedgerManager::open_or_init(&cfg).expect("reopen dst");
        assert_eq!(reopened.validated(), (2, hash2));
        assert_eq!(reopened.lcl(), (2, hash2));
        let restored = reopened
            .get_snapshot(&hash2)
            .unwrap()
            .expect("seq 2 stored");
        assert_eq!(restored.header.account_hash, hdr2.account_hash);
        assert_eq!(restored.header.tx_hash, hdr2.tx_hash);
        assert!(reopened.resident_snapshots().len() <= 3);

        overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn node_fetch_does_not_reask_on_the_header_retry_timer() {
        const {
            assert!(
                SYNC_FETCH_STALL_MS > SYNC_RETRY_INTERVAL_MS * 4,
                "expiring a node ask on the 1.2s timer re-asks work still in flight"
            );
        }
        assert_eq!(SYNC_FETCH_DEPTH, 1, "depth 3 on a 256-id ask pegs apply");
    }

    #[test]
    fn live_header_preempts_active_backfill_and_stalled_active() {
        let mut sync = SyncEngine::new();
        let backfill_hash = Hash256([0x11; 32]);
        let live_hash = Hash256([0x22; 32]);
        let backfill_hdr = LedgerHeader {
            ledger_seq: 100,
            ..Default::default()
        };
        let live_hdr = LedgerHeader {
            ledger_seq: 105,
            ..Default::default()
        };

        // 1. Active backfill is immediately demoted to HeaderOnly when a live HeaderOnly waits.
        sync.pending_ledgers.insert(
            backfill_hash,
            PendingLedgerSync {
                ledger_seq: Some(100),
                stage: LedgerSyncStage::Active {
                    acq: 1,
                    header: Box::new(backfill_hdr),
                    queued_batches: VecDeque::new(),
                    started_ms: 1_000,
                    last_progress_ms: 1_000,
                    nodes_applied: 0,
                    has_state_base: true,
                },
                last_request_ms: 1_000,
                attempts: 0,
                is_backfill: true,
            },
        );
        sync.pending_ledgers.insert(
            live_hash,
            PendingLedgerSync {
                ledger_seq: Some(105),
                stage: LedgerSyncStage::HeaderOnly {
                    header: Box::new(live_hdr.clone()),
                },
                last_request_ms: 1_050,
                attempts: 0,
                is_backfill: false,
            },
        );
        sync.preempt_stalled_active(1_100);
        assert_eq!(sync.resident_tree_count(), 0);
        assert!(matches!(
            sync.pending_ledgers.get(&backfill_hash).map(|e| &e.stage),
            Some(LedgerSyncStage::HeaderOnly { .. })
        ));

        // 2. Stalled live Active is aborted after ACTIVE_STALL_PREEMPT_MS when a newer live
        // HeaderOnly ledger is waiting, but NOT before the threshold.
        let newer_hash = Hash256([0x33; 32]);
        let newer_hdr = LedgerHeader {
            ledger_seq: 106,
            ..Default::default()
        };
        sync.pending_ledgers.insert(
            live_hash,
            PendingLedgerSync {
                ledger_seq: Some(105),
                stage: LedgerSyncStage::Active {
                    acq: 2,
                    header: Box::new(live_hdr),
                    queued_batches: VecDeque::new(),
                    started_ms: 2_000,
                    last_progress_ms: 2_000,
                    nodes_applied: 0,
                    has_state_base: true,
                },
                last_request_ms: 2_000,
                attempts: 0,
                is_backfill: false,
            },
        );
        sync.pending_ledgers.insert(
            newer_hash,
            PendingLedgerSync {
                ledger_seq: Some(106),
                stage: LedgerSyncStage::HeaderOnly {
                    header: Box::new(newer_hdr),
                },
                last_request_ms: 3_000,
                attempts: 0,
                is_backfill: false,
            },
        );
        sync.preempt_stalled_active(2_000 + ACTIVE_STALL_PREEMPT_MS - 1);
        assert_eq!(sync.resident_tree_count(), 1);
        sync.preempt_stalled_active(2_000 + ACTIVE_STALL_PREEMPT_MS);
        assert_eq!(sync.resident_tree_count(), 0);
        assert!(!sync.pending_ledgers.contains_key(&live_hash));
        assert!(sync.pending_ledgers.contains_key(&newer_hash));
    }

    #[test]
    fn base_lane_is_not_blocked_by_bulk_peer_slots() {
        let mut sync = SyncEngine::new();
        let peer_id = PeerId(7);
        let (pk, _) = Seed::from_passphrase("base-lane-test")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let peers = vec![xrpl_overlay::PeerInfo {
            id: peer_id,
            addr: "127.0.0.1:51235".parse().unwrap(),
            direction: xrpl_overlay::PeerDirection::Outbound,
            tls: false,
            tls_version: None,
            user_agent: None,
            state: xrpl_overlay::PeerState::Active,
            protocol_version: ProtocolVersion::V2_3,
            public_key: pk,
            closed_ledger: None,
            previous_ledger: None,
            ledger_seq: Some(100),
            node_status: None,
            tracking: xrpl_overlay::TrackingState::Unknown,
            latency: Some(std::time::Duration::from_millis(12)),
        }];
        sync.peer_slots.insert(
            peer_id,
            PeerSlot {
                request: 1,
                hash: Hash256([0xAA; 32]),
                kind: PeerSlotKind::Nodes {
                    acq: 1,
                    batch: 1,
                    map: MapKind::State,
                },
                sent_ms: 1_000,
                state: PeerSlotState::Sent,
            },
        );
        // Bulk lane is occupied, but fast LiBase lane is still free for this peer.
        assert!(sync
            .ordered_free_peers(&peers, Some(100), false, false, 1_000)
            .is_empty());
        assert_eq!(
            sync.ordered_free_peers(&peers, Some(100), true, false, 1_000),
            vec![peer_id]
        );
    }

    #[test]
    fn ordered_free_peers_skips_backed_off_peers_while_healthy_peer_exists() {
        let mut sync = SyncEngine::new();
        let (pk, _) = Seed::from_passphrase("backoff-filter-test")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let make_peer = |id: u64, rtt_ms: u64| xrpl_overlay::PeerInfo {
            id: PeerId(id),
            addr: "127.0.0.1:51235".parse().unwrap(),
            direction: xrpl_overlay::PeerDirection::Outbound,
            tls: false,
            tls_version: None,
            user_agent: None,
            state: xrpl_overlay::PeerState::Active,
            protocol_version: ProtocolVersion::V2_3,
            public_key: pk,
            closed_ledger: None,
            previous_ledger: None,
            ledger_seq: Some(100),
            node_status: None,
            tracking: xrpl_overlay::TrackingState::Unknown,
            latency: Some(std::time::Duration::from_millis(rtt_ms)),
        };
        let healthy = PeerId(1);
        let flaky = PeerId(2);
        let peers = vec![make_peer(1, 50), make_peer(2, 15)];

        // Put `flaky` into exponential backoff via timeout at t=1_000 (15s backoff -> 16_000).
        sync.peer_model.record_timeout(flaky, 2_500, false, 1_000);

        // Even when `healthy` is busy, `flaky` is skipped while backed off.
        sync.peer_slots.insert(
            healthy,
            PeerSlot {
                request: 1,
                hash: Hash256([0xBB; 32]),
                kind: PeerSlotKind::Nodes {
                    acq: 1,
                    batch: 1,
                    map: MapKind::State,
                },
                sent_ms: 1_000,
                state: PeerSlotState::Sent,
            },
        );
        assert!(sync
            .ordered_free_peers(&peers, Some(100), false, false, 5_000)
            .is_empty());

        // Once all peers are backed off, fall back so sync never deadlocks.
        sync.peer_model.record_timeout(healthy, 2_500, false, 5_000);
        assert_eq!(
            sync.ordered_free_peers(&peers, Some(100), false, false, 5_000),
            vec![flaky]
        );
    }

    #[tokio::test]
    async fn slow_node_slot_hedges_to_idle_peer_and_cancels_loser_without_timeout() {
        let mut sync = SyncEngine::new();
        let hash = Hash256([0x42; 32]);
        let slow_peer = PeerId(10);
        let fast_peer = PeerId(11);
        let acq = 7;
        let batch = 99;
        let node_id = [0x01u8; 33];

        // Slow peer holds batch 99 sent at t=1_000.
        sync.in_flight_batch_ids.insert((acq, batch), vec![node_id]);
        sync.peer_slots.insert(
            slow_peer,
            PeerSlot {
                request: 1,
                hash,
                kind: PeerSlotKind::Nodes {
                    acq,
                    batch,
                    map: MapKind::State,
                },
                sent_ms: 1_000,
                state: PeerSlotState::Sent,
            },
        );

        // Simulate hedge dispatched to fast_peer at t=1_350 (SYNC_NODE_HEDGE_MS).
        sync.hedged_batches.insert((acq, batch));
        sync.peer_slots.insert(
            fast_peer,
            PeerSlot {
                request: 2,
                hash,
                kind: PeerSlotKind::Nodes {
                    acq,
                    batch,
                    map: MapKind::State,
                },
                sent_ms: 1_350,
                state: PeerSlotState::Sent,
            },
        );

        // Fast peer wins at t=1_390 -> slow_peer's slot is cancelled with 0 timeouts.
        sync.cancel_hedged_node_slots(acq, batch, fast_peer, 1_390);
        assert!(!sync.peer_slots.contains_key(&slow_peer));
        assert!(sync.peer_slots.contains_key(&fast_peer));
        assert_eq!(sync.telemetry().peer_slot_timeouts_total, 0);

        // Slow peer's hedge loss lowers its ranking below an equally fast peer.
        let ctx = PeerContext {
            overlay_rtt_ms: 40,
            seq_lag: 0.0,
            is_backfill: false,
            stalled: false,
        };
        sync.peer_model
            .record_reply(fast_peer, 40, 16, 0, false, false);
        assert!(sync.peer_model.score(fast_peer, ctx) > sync.peer_model.score(slow_peer, ctx));
    }

    #[tokio::test]
    async fn corrupt_reply_isolates_peer_without_failing_acquisition() {
        use std::time::Duration;
        use xrpl_overlay::messages::TMLedgerNode;
        use xrpl_shamap::SHAMapNodeID;

        let mut state_map = SHAMap::new(SHAMapKind::State);
        let mut k0 = [0u8; 32];
        k0[0] = 0x01;
        state_map.insert(k0, vec![0xAA; 64]).unwrap();
        state_map.set_immutable();
        let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        tx_map.set_immutable();

        let mut header = LedgerHeader {
            ledger_seq: 42,
            drops: 100_000_000_000,
            parent_hash: [7u8; 32],
            tx_hash: tx_map.root_hash(),
            account_hash: state_map.root_hash(),
            parent_close_time: 100,
            close_time: 110,
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            validated: false,
            accepted: true,
        };
        header.update_hash();
        let hash = header.hash256();

        let mut sync = SyncEngine::new();
        let mut dst = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("dst genesis");
        let (pk, sk) = Seed::from_passphrase("corrupt-peer-isolation")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (overlay, _rx) =
            OverlayManager::start(OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap()))
                .await
                .unwrap();

        let bad_peer = PeerId(10);
        let good_peer = PeerId(11);
        sync.start_acquire_ledger(hash, Some(42), 100, &dst, &overlay)
            .await;

        // Deliver LiBase without root nodes so coordinator enters AwaitingRoot.
        let base_cookie = sync.alloc_cookie();
        sync.base_slots.insert(
            good_peer,
            PeerSlot {
                request: base_cookie,
                hash,
                kind: PeerSlotKind::Base,
                sent_ms: 100,
                state: PeerSlotState::Sent,
            },
        );
        let base_reply =
            TMLedgerData::from_ledger_base(&header, None, None, Some(base_cookie)).unwrap();
        sync.handle_ledger_data(good_peer, base_reply, 110, &mut dst, &overlay)
            .await
            .unwrap();

        // Wait for coordinator to ask for the state root.
        let (acq, root_batch) = loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), sync.next_fetch_event())
                .await
                .expect("timed out waiting for root AskBatch")
                .expect("coordinator closed");
            if let FetchEvent::Asks { acq, mut batches } = ev {
                break (acq, batches.remove(0));
            }
        };

        // Bad peer sends a corrupt root node (valid leaf wire format, wrong hash).
        let bad_cookie = sync.alloc_cookie();
        sync.peer_slots.insert(
            bad_peer,
            PeerSlot {
                request: bad_cookie,
                hash,
                kind: PeerSlotKind::Nodes {
                    acq,
                    batch: root_batch.id,
                    map: root_batch.map,
                },
                sent_ms: 120,
                state: PeerSlotState::Sent,
            },
        );
        let mut wrong_leaf = vec![0xBB; 64];
        wrong_leaf.extend_from_slice(&[0x99; 32]);
        wrong_leaf.push(xrpl_shamap::WIRE_TYPE_ACCOUNT_STATE);
        let bad_reply = TMLedgerData {
            ledger_hash: hash,
            ledger_seq: 42,
            info_type: TMLedgerInfoType::LiAsNode,
            nodes: vec![TMLedgerNode {
                nodeid: Some(SHAMapNodeID::root().to_bytes().to_vec()),
                nodedata: wrong_leaf,
                id: None,
                depth: None,
            }],
            request_cookie: Some(bad_cookie),
            error: None,
        };
        sync.handle_ledger_data(bad_peer, bad_reply, 130, &mut dst, &overlay)
            .await
            .unwrap();

        // Coordinator must emit ReplyAcked { bad_peer: true } instead of Failed.
        let ack = tokio::time::timeout(Duration::from_secs(2), sync.next_fetch_event())
            .await
            .expect("timed out waiting for ReplyAcked")
            .expect("coordinator closed");
        match &ack {
            FetchEvent::ReplyAcked {
                peer,
                bad_peer: is_bad,
                applied,
                unused,
                ..
            } => {
                assert_eq!(*peer, bad_peer);
                assert!(*is_bad);
                assert_eq!(*applied, 0);
                assert!(*unused >= 1);
            }
            other => panic!(
                "expected ReplyAcked, got {:?}",
                std::mem::discriminant(other)
            ),
        }
        sync.handle_fetch_event(ack, 140, &dst, &overlay).await;
        assert!(sync.stalled_peers.contains_key(&bad_peer));
        assert_eq!(sync.resident_tree_count(), 1);

        // Next AskBatch re-asks for the root; good_peer supplies valid root + completes fetch.
        let retry_batch = loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), sync.next_fetch_event())
                .await
                .expect("timed out waiting for retry AskBatch")
                .expect("coordinator closed");
            if let FetchEvent::Asks { mut batches, .. } = ev {
                break batches.remove(0);
            }
        };
        let good_cookie = sync.alloc_cookie();
        sync.peer_slots.insert(
            good_peer,
            PeerSlot {
                request: good_cookie,
                hash,
                kind: PeerSlotKind::Nodes {
                    acq,
                    batch: retry_batch.id,
                    map: retry_batch.map,
                },
                sent_ms: 150,
                state: PeerSlotState::Sent,
            },
        );
        let ids: Vec<SHAMapNodeID> = retry_batch
            .ids
            .iter()
            .map(|b| SHAMapNodeID::from_bytes(b).unwrap())
            .collect();
        let good_nodes = TMLedgerData::from_shamap_nodes(
            hash,
            42,
            TMLedgerInfoType::LiAsNode,
            &state_map,
            &ids,
            2,
            true,
        )
        .unwrap()
        .with_request_cookie(Some(good_cookie));
        sync.handle_ledger_data(good_peer, good_nodes, 160, &mut dst, &overlay)
            .await
            .unwrap();

        let finished = loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), sync.next_fetch_event())
                .await
                .expect("timed out waiting for Finished")
                .expect("coordinator closed");
            if let FetchEvent::Finished(f) = ev {
                break *f;
            }
        };
        assert_eq!(finished.hash, hash);
        overlay.shutdown().await;
    }

    #[tokio::test]
    async fn unsolicited_tx_set_error_does_not_burn_attempts() {
        let mut sync = SyncEngine::new();
        let mut dst = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("dst genesis");
        let (pk, sk) = Seed::from_passphrase("unsolicited-txset-err")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (overlay, _rx) =
            OverlayManager::start(OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap()))
                .await
                .unwrap();

        let tx_set_hash = Hash256([0x55; 32]);
        let unqueried_peer = PeerId(2);
        sync.start_acquire_tx_set(tx_set_hash, 100, &overlay).await;
        let attempts_before = sync.pending_tx_sets.get(&tx_set_hash).unwrap().attempts;

        let unsolicited_err = empty_ledger_reply(
            tx_set_hash,
            0,
            TMLedgerInfoType::LiTsCandidate,
            None,
            TMReplyError::ReNoNode,
        );
        sync.handle_ledger_data(unqueried_peer, unsolicited_err, 110, &mut dst, &overlay)
            .await
            .unwrap();

        let entry = sync.pending_tx_sets.get(&tx_set_hash).unwrap();
        assert_eq!(entry.attempts, attempts_before);
        assert!(!entry.failed_peers.contains(&unqueried_peer));
        overlay.shutdown().await;
    }

    #[tokio::test]
    async fn locally_available_live_ledger_is_pruned_without_preempting_backfill() {
        let mut sync = SyncEngine::new();
        let dst = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("dst genesis");
        let (pk, sk) = Seed::from_passphrase("sync-prune-locally-avail")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (overlay, _rx) =
            OverlayManager::start(OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap()))
                .await
                .unwrap();

        let backfill_hash = Hash256([0x11; 32]);
        let backfill_hdr = LedgerHeader {
            ledger_seq: 100,
            ..LedgerHeader::default()
        };
        sync.pending_ledgers.insert(
            backfill_hash,
            PendingLedgerSync {
                ledger_seq: Some(100),
                is_backfill: true,
                stage: LedgerSyncStage::Active {
                    acq: 1,
                    header: Box::new(backfill_hdr),
                    queued_batches: VecDeque::new(),
                    started_ms: 100,
                    last_progress_ms: 100,
                    nodes_applied: 0,
                    has_state_base: false,
                },
                last_request_ms: 100,
                attempts: 0,
            },
        );

        // Insert a live HeaderOnly entry for a ledger that is ALREADY locally available
        // in `dst` (genesis). `poll_retries` must prune it BEFORE `preempt_stalled_active`
        // so the active backfill is not needlessly preempted.
        let (_, local_hash) = dst.lcl();
        let local_hdr = dst.get_header(&local_hash).expect("genesis header");
        sync.pending_ledgers.insert(
            local_hash,
            PendingLedgerSync {
                ledger_seq: Some(local_hdr.ledger_seq),
                is_backfill: false,
                stage: LedgerSyncStage::HeaderOnly {
                    header: Box::new(local_hdr),
                },
                last_request_ms: 100,
                attempts: 0,
            },
        );

        sync.poll_retries(200, &dst, &overlay).await;

        assert!(
            !sync.pending_ledgers.contains_key(&local_hash),
            "locally available ledger must be pruned from pending_ledgers"
        );
        assert!(
            matches!(
                sync.pending_ledgers.get(&backfill_hash).map(|e| &e.stage),
                Some(LedgerSyncStage::Active { acq: 1, .. })
            ),
            "active backfill must remain Active when the live entry was already local"
        );
        overlay.shutdown().await;
    }

    #[tokio::test]
    async fn negative_cache_records_misses_and_avoids_reprobing_local_source() {
        use std::sync::{Arc, Mutex};
        use std::time::Duration;
        use xrpl_shamap::SHAMapNodeID;

        // Build a 3-level state tree under root branch 0x0* with two depth-2 inner
        // subtrees (0x00* and 0x01*) plus a second root branch 0x1* so the root is an
        // inner node and branch 0 has multiple unloaded depth-2 children.
        let mut state_map = SHAMap::new(SHAMapKind::State);
        for (b0, b1) in [
            (0x00u8, 0x00u8),
            (0x00u8, 0x10u8),
            (0x01u8, 0x00u8),
            (0x01u8, 0x10u8),
            (0x10u8, 0x00u8),
        ] {
            let mut key = [0u8; 32];
            key[0] = b0;
            key[1] = b1;
            state_map.insert(key, vec![b0, b1, 0xCC, 0xDD]).unwrap();
        }
        state_map.set_immutable();
        let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        tx_map.set_immutable();

        let mut header = LedgerHeader {
            ledger_seq: 50,
            drops: 100_000_000_000,
            parent_hash: [3u8; 32],
            tx_hash: tx_map.root_hash(),
            account_hash: state_map.root_hash(),
            parent_close_time: 100,
            close_time: 110,
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            validated: false,
            accepted: true,
        };
        header.update_hash();
        let hash = header.hash256();

        let probes: Arc<Mutex<HashMap<[u8; 32], usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let probes_ref = Arc::clone(&probes);
        let local: coordinator::LocalSource = Arc::new(move |h: &[u8; 32]| {
            *probes_ref.lock().unwrap().entry(*h).or_insert(0) += 1;
            None
        });

        let base_msg =
            TMLedgerData::from_ledger_base(&header, Some(&state_map), Some(&tx_map), Some(1))
                .unwrap();
        let (_, state_root_wire, tx_root_wire) = base_msg.decode_base_header().unwrap();

        let mut fetch = FetchHandle::start(&FetchOptions {
            workers: Some(1),
            before_apply: None,
        });
        fetch.submit_control(Command::Begin(Box::new(BeginFetch {
            acq: 1,
            hash,
            header: header.clone(),
            base: None,
            external_base: None,
            state_root: state_root_wire.map(ToOwned::to_owned),
            tx_root: tx_root_wire.map(ToOwned::to_owned),
            local: Some(local),
            window: 4,
        })));

        // Drain initial AskBatches until we have the depth-1 ask for branch 0 (0x0*).
        let branch0_id = SHAMapNodeID::root().child(0).unwrap();
        let branch1_id = SHAMapNodeID::root().child(1).unwrap();
        let mut initial_batches = Vec::new();
        let mut have_b0 = false;
        let mut have_b1 = false;
        while !(have_b0 && have_b1) {
            let ev = tokio::time::timeout(Duration::from_secs(2), fetch.next_event())
                .await
                .expect("timed out waiting for initial Asks")
                .expect("coordinator closed");
            if let FetchEvent::Asks { batches, .. } = ev {
                for b in batches {
                    for raw in &b.ids {
                        let nid = SHAMapNodeID::from_bytes(raw).unwrap();
                        if nid == branch0_id {
                            have_b0 = true;
                        } else if nid == branch1_id {
                            have_b1 = true;
                        }
                    }
                    initial_batches.push(b);
                }
            }
        }

        // Reply 1: send depth-1 nodes only (query_depth = 0), exposing depth-2 children
        // 0x00 and 0x01 under branch 0 (while branch 1 is a leaf and completes).
        for (idx, batch) in initial_batches.into_iter().enumerate() {
            let ids: Vec<SHAMapNodeID> = batch
                .ids
                .iter()
                .map(|b| SHAMapNodeID::from_bytes(b).unwrap())
                .collect();
            let reply = TMLedgerData::from_shamap_nodes(
                hash,
                50,
                TMLedgerInfoType::LiAsNode,
                &state_map,
                &ids,
                0,
                true,
            )
            .unwrap();
            fetch
                .try_submit(Command::Reply(Box::new(ReplyJob {
                    acq: 1,
                    peer: PeerId(1),
                    request: 10 + idx as u32,
                    map: MapKind::State,
                    batch: Some(batch.id),
                    nodes: reply.nodes,
                    window: 4,
                })))
                .ok()
                .expect("submit depth-1 reply");
        }

        // Wait for the depth-2 AskBatch containing both 0x00 and 0x01 under branch 0.
        let second_batch = loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), fetch.next_event())
                .await
                .expect("timed out waiting for depth-2 Asks")
                .expect("coordinator closed");
            if let FetchEvent::Asks { mut batches, .. } = ev {
                if let Some(pos) = batches
                    .iter()
                    .position(|b| b.ids.iter().all(|raw| raw[32] == 2))
                {
                    break batches.remove(pos);
                }
            }
        };
        assert_eq!(second_batch.ids.len(), 2, "expected 0x00 and 0x01 missing");

        // Reply 2: deliver ONLY 0x00 (plus its leaves via depth=1), leaving 0x01 missing.
        // The frontier re-scan on branch 0 must NOT re-probe 0x01 in `local` and must
        // record a negative cache hit (`local_neg_cache_hits > 0`).
        let id_00 = SHAMapNodeID::from_bytes(&second_batch.ids[0]).unwrap();
        let id_01 = SHAMapNodeID::from_bytes(&second_batch.ids[1]).unwrap();
        let reply2 = TMLedgerData::from_shamap_nodes(
            hash,
            50,
            TMLedgerInfoType::LiAsNode,
            &state_map,
            &[id_00],
            1,
            true,
        )
        .unwrap();
        fetch
            .try_submit(Command::Reply(Box::new(ReplyJob {
                acq: 1,
                peer: PeerId(1),
                request: 2,
                map: MapKind::State,
                batch: Some(second_batch.id),
                nodes: reply2.nodes,
                window: 4,
            })))
            .ok()
            .expect("submit reply 2");

        // Wait for ReplyAcked for reply 2.
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), fetch.next_event())
                .await
                .expect("timed out waiting for reply 2 ack")
                .expect("coordinator closed");
            if matches!(ev, FetchEvent::ReplyAcked { request: 2, .. }) {
                break;
            }
        }

        let (local_hits, neg_hits) = fetch.local_lookup_stats();
        assert_eq!(local_hits, 0);
        assert!(
            neg_hits > 0,
            "negative cache must record hits when still-missing hashes are revisited, got {neg_hits}"
        );
        {
            let map = probes.lock().unwrap();
            assert!(!map.is_empty(), "expected local source probes");
            for (h, &count) in map.iter() {
                assert_eq!(
                    count,
                    1,
                    "hash {:02x?} was probed {count} times in local source instead of once",
                    &h[..4]
                );
            }
        }

        // Reply 3: deliver 0x01 and its leaves to complete and verify the ledger.
        let reply3 = TMLedgerData::from_shamap_nodes(
            hash,
            50,
            TMLedgerInfoType::LiAsNode,
            &state_map,
            &[id_01],
            1,
            true,
        )
        .unwrap();
        fetch
            .try_submit(Command::Reply(Box::new(ReplyJob {
                acq: 1,
                peer: PeerId(1),
                request: 3,
                map: MapKind::State,
                batch: None,
                nodes: reply3.nodes,
                window: 4,
            })))
            .ok()
            .expect("submit reply 3");

        let finished = loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), fetch.next_event())
                .await
                .expect("timed out waiting for Finished")
                .expect("coordinator closed");
            if let FetchEvent::Finished(done) = ev {
                break *done;
            }
        };
        assert!(finished.state_map.is_complete());
        assert!(finished.tx_map.is_complete());
        assert_eq!(finished.state_map.root_hash(), header.account_hash);
        assert_eq!(finished.tx_map.root_hash(), header.tx_hash);
    }

    #[tokio::test]
    async fn frontier_scans_do_not_reprobe_pruned_external_base_or_duplicate_replies() {
        use std::sync::{Arc, Mutex};
        use std::time::Duration;
        use xrpl_shamap::{SHAMapNodeID, SHAMapSlotView};

        // Build a base state tree with 16 leaves across all 16 depth-2 slots of branch 0
        // plus one leaf in branch 1. Then build a target tree that modifies ONLY 2 of the
        // 16 depth-2 slots under branch 0 (slots 0x00 and 0x01), leaving 14 identical.
        let mut base_map = SHAMap::new(SHAMapKind::State);
        for slot in 0..16u8 {
            let mut key = [0u8; 32];
            key[0] = slot; // nibble 0 = 0, nibble 1 = slot
            key[1] = 0x11;
            base_map.insert(key, vec![slot, 0xAA, 0xBB, 0xCC]).unwrap();
        }
        let mut other_key = [0u8; 32];
        other_key[0] = 0x10;
        base_map.insert(other_key, vec![0x99; 8]).unwrap();
        base_map.set_immutable();

        let mut target_map = base_map.snapshot();
        for changed_slot in [0x00u8, 0x01u8] {
            let mut key = [0u8; 32];
            key[0] = changed_slot;
            key[1] = 0x11;
            target_map
                .update(key, vec![changed_slot, 0xFF, 0xEE, 0xDD])
                .unwrap();
        }
        target_map.set_immutable();

        let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        tx_map.set_immutable();
        let mut header = LedgerHeader {
            ledger_seq: 60,
            drops: 100_000_000_000,
            parent_hash: [4u8; 32],
            tx_hash: tx_map.root_hash(),
            account_hash: target_map.root_hash(),
            parent_close_time: 100,
            close_time: 110,
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            validated: false,
            accepted: true,
        };
        header.update_hash();
        let hash = header.hash256();

        // Counting ExternalBase backed by `base_map`.
        type ProbeKey = (u8, [u8; 32], [u8; 32]);
        let ext_probes: Arc<Mutex<HashMap<ProbeKey, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let ext_probes_ref = Arc::clone(&ext_probes);
        let base_arc = Arc::new(base_map);
        let external_base: xrpl_shamap::ExternalBase =
            Arc::new(move |depth: u8, path: &[u8; 32], expected: &[u8; 32]| {
                *ext_probes_ref
                    .lock()
                    .unwrap()
                    .entry((depth, *path, *expected))
                    .or_insert(0) += 1;
                match base_arc.slot_at(depth, path) {
                    Ok(
                        SHAMapSlotView::Inner { hash }
                        | SHAMapSlotView::Leaf { hash, .. }
                        | SHAMapSlotView::Unloaded { hash },
                    ) => hash == *expected,
                    _ => false,
                }
            });

        let base_msg =
            TMLedgerData::from_ledger_base(&header, Some(&target_map), Some(&tx_map), Some(1))
                .unwrap();
        let (_, state_root_wire, tx_root_wire) = base_msg.decode_base_header().unwrap();

        let mut fetch = FetchHandle::start(&FetchOptions {
            workers: Some(2),
            before_apply: None,
        });
        fetch.submit_control(Command::Begin(Box::new(BeginFetch {
            acq: 1,
            hash,
            header: header.clone(),
            base: None,
            external_base: Some(external_base),
            state_root: state_root_wire.map(ToOwned::to_owned),
            tx_root: tx_root_wire.map(ToOwned::to_owned),
            local: None,
            window: 4,
        })));

        // Initial AskBatch asks only for changed root branch 0 (branch 1 is pruned by external_base).
        let first_batch = loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), fetch.next_event())
                .await
                .expect("timed out waiting for branch-0 ask")
                .expect("coordinator closed");
            if let FetchEvent::Asks { mut batches, .. } = ev {
                break batches.remove(0);
            }
        };
        assert_eq!(
            first_batch.ids.len(),
            1,
            "unchanged branch 1 must be pruned"
        );

        // Reply 1: send depth-1 inner node for branch 0 (query_depth = 0).
        // 14 of its 16 children match `external_base`; only 0x00 and 0x01 remain missing.
        let ids1: Vec<SHAMapNodeID> = first_batch
            .ids
            .iter()
            .map(|b| SHAMapNodeID::from_bytes(b).unwrap())
            .collect();
        let reply1 = TMLedgerData::from_shamap_nodes(
            hash,
            60,
            TMLedgerInfoType::LiAsNode,
            &target_map,
            &ids1,
            0,
            true,
        )
        .unwrap();
        fetch
            .try_submit(Command::Reply(Box::new(ReplyJob {
                acq: 1,
                peer: PeerId(1),
                request: 1,
                map: MapKind::State,
                batch: Some(first_batch.id),
                nodes: reply1.nodes.clone(),
                window: 4,
            })))
            .ok()
            .expect("submit reply 1");

        let second_batch = loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), fetch.next_event())
                .await
                .expect("timed out waiting for depth-2 asks")
                .expect("coordinator closed");
            if let FetchEvent::Asks { mut batches, .. } = ev {
                break batches.remove(0);
            }
        };
        assert_eq!(
            second_batch.ids.len(),
            2,
            "only the 2 changed depth-2 slots must be requested"
        );

        // Send a duplicate of reply 1 (`applied == 0`): must NOT trigger any extra
        // `external_base` probes at all.
        let probes_before_dup: usize = ext_probes.lock().unwrap().values().sum();
        fetch
            .try_submit(Command::Reply(Box::new(ReplyJob {
                acq: 1,
                peer: PeerId(2),
                request: 2,
                map: MapKind::State,
                batch: None,
                nodes: reply1.nodes,
                window: 4,
            })))
            .ok()
            .expect("submit duplicate reply");
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), fetch.next_event())
                .await
                .expect("timed out waiting for duplicate reply ack")
                .expect("coordinator closed");
            if let FetchEvent::ReplyAcked {
                request: 2,
                applied,
                ..
            } = ev
            {
                assert_eq!(applied, 0);
                break;
            }
        }
        let probes_after_dup: usize = ext_probes.lock().unwrap().values().sum();
        assert_eq!(
            probes_after_dup, probes_before_dup,
            "duplicate reply with applied == 0 must not re-scan frontier or re-probe external_base"
        );

        // Deliver the 2 changed depth-2 leaves one at a time so `shard_frontier` runs
        // multiple times and `shard.seal()` verifies all 14 pruned subtrees.
        let id_00 = SHAMapNodeID::from_bytes(&second_batch.ids[0]).unwrap();
        let id_01 = SHAMapNodeID::from_bytes(&second_batch.ids[1]).unwrap();
        for (req_id, nid) in [(3u32, id_00), (4u32, id_01)] {
            let reply = TMLedgerData::from_shamap_nodes(
                hash,
                60,
                TMLedgerInfoType::LiAsNode,
                &target_map,
                &[nid],
                0,
                true,
            )
            .unwrap();
            fetch
                .try_submit(Command::Reply(Box::new(ReplyJob {
                    acq: 1,
                    peer: PeerId(1),
                    request: req_id,
                    map: MapKind::State,
                    batch: None,
                    nodes: reply.nodes,
                    window: 4,
                })))
                .ok()
                .expect("submit changed leaf");
        }

        let finished = loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), fetch.next_event())
                .await
                .expect("timed out waiting for Finished")
                .expect("coordinator closed");
            if let FetchEvent::Finished(done) = ev {
                break *done;
            }
        };
        assert_eq!(finished.state_map.root_hash(), header.account_hash);
        assert_eq!(finished.tx_map.root_hash(), header.tx_hash);

        // Every `(depth, path, hash)` must have been probed in `external_base` at most ONCE
        // across all frontier passes AND final `seal()` verification.
        let probe_map = ext_probes.lock().unwrap();
        assert!(
            probe_map.len() >= 15,
            "expected at least 15 distinct external_base probes, got {}",
            probe_map.len()
        );
        for ((depth, _, _), &count) in probe_map.iter() {
            assert_eq!(
                count, 1,
                "external_base subtree at depth {depth} was re-probed {count} times"
            );
        }
    }

    #[tokio::test]
    async fn bonneville_external_base_prunes_same_seq_and_historical_backfill_without_full_hydration(
    ) {
        use std::time::Duration;
        use xrpl_shamap::SHAMapNodeID;

        let dir = std::env::temp_dir().join(format!(
            "xrpl-sync-bonneville-prune-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let ini = format!(
            "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
            dir.display(),
            dir.display()
        );
        let mut cfg = crate::config::ValidatorConfig::from_ini_str(&ini, &dir).unwrap();
        cfg.start_fresh = true;
        let mut dst = LedgerManager::open_or_init(&cfg).expect("open bonneville dst");
        assert!(dst.uses_bonneville_only_state());

        // Close ledgers 2 and 3 so Bonneville tip_seq == 3 > 1.
        let mut cur_hdr = dst.lcl_snapshot().unwrap().header;
        for seq in 2..=3u32 {
            cur_hdr = dst
                .close_ledger(&CloseLedgerRequest {
                    parent_header: cur_hdr,
                    tx_set: TxSet::new(),
                    ordered_txs: Vec::new(),
                    close_time: 100 + seq * 10,
                    close_time_agreed: true,
                    close_time_resolution: 10,
                    consensus_fail: false,
                })
                .unwrap();
        }
        let tip_seq = cur_hdr.ledger_seq;
        assert_eq!(tip_seq, 3);

        // `LedgerManager::external_state_base` returns None for `target_seq <= tip_seq`,
        // but `SyncEngine::bonneville_external_base` must provide O(1) pruning for both
        // historical backfill (`seq 2 < tip`) and same-seq fork recovery (`seq 3 == tip`).
        assert!(dst.external_state_base(2).is_none());
        assert!(dst.external_state_base(3).is_none());
        assert!(SyncEngine::bonneville_external_base(&dst, 2).is_some());
        assert!(SyncEngine::bonneville_external_base(&dst, 3).is_some());

        // Build a same-seq fork ledger at seq 3 with 1 extra account leaf in state.
        let snap3 = dst.get_snapshot(&cur_hdr.hash256()).unwrap().unwrap();
        let mut fork_state = snap3.state_map.snapshot();
        let mut fork_key = [0xAB; 32];
        fork_key[0] = 0xF0;
        fork_state
            .insert(fork_key, vec![0xDE, 0xAD, 0xBE, 0xEF])
            .unwrap();
        fork_state.set_immutable();

        let mut fork_hdr = cur_hdr.clone();
        fork_hdr.account_hash = fork_state.root_hash();
        fork_hdr.close_time += 1;
        fork_hdr.update_hash();
        let fork_hash = fork_hdr.hash256();
        let fork_tx = snap3.tx_map.clone();

        let (pk, sk) = Seed::from_passphrase("bonneville-prune-node")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (overlay, _rx) =
            OverlayManager::start(OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap()))
                .await
                .unwrap();

        let mut sync = SyncEngine::new();
        let peer = PeerId(9);
        sync.start_acquire_ledger(fork_hash, Some(3), 100, &dst, &overlay)
            .await;

        let base_cookie = sync.alloc_cookie();
        sync.base_slots.insert(
            peer,
            PeerSlot {
                request: base_cookie,
                hash: fork_hash,
                kind: PeerSlotKind::Base,
                sent_ms: 100,
                state: PeerSlotState::Sent,
            },
        );
        let base_reply = TMLedgerData::from_ledger_base(
            &fork_hdr,
            Some(&fork_state),
            Some(&fork_tx),
            Some(base_cookie),
        )
        .unwrap();
        sync.handle_ledger_data(peer, base_reply, 110, &mut dst, &overlay)
            .await
            .unwrap();

        // Active stage must have `has_state_base = true` (so query_depth = 0).
        assert!(matches!(
            sync.pending_ledgers.get(&fork_hash).map(|e| &e.stage),
            Some(LedgerSyncStage::Active {
                has_state_base: true,
                ..
            })
        ));

        let finished = loop {
            let ev = tokio::time::timeout(Duration::from_secs(5), sync.next_fetch_event())
                .await
                .expect("timed out waiting for fork ledger event")
                .expect("coordinator closed");
            if let FetchEvent::Asks { acq, ref batches } = ev {
                for batch in batches {
                    let cookie = sync.alloc_cookie();
                    sync.peer_slots.insert(
                        peer,
                        PeerSlot {
                            request: cookie,
                            hash: fork_hash,
                            kind: PeerSlotKind::Nodes {
                                acq,
                                batch: batch.id,
                                map: batch.map,
                            },
                            sent_ms: 120,
                            state: PeerSlotState::Sent,
                        },
                    );
                    let ids: Vec<SHAMapNodeID> = batch
                        .ids
                        .iter()
                        .map(|b| SHAMapNodeID::from_bytes(b).unwrap())
                        .collect();
                    let (itype, map) = match batch.map {
                        MapKind::State => (TMLedgerInfoType::LiAsNode, &fork_state),
                        MapKind::Tx => (TMLedgerInfoType::LiTxNode, &fork_tx),
                    };
                    let reply =
                        TMLedgerData::from_shamap_nodes(fork_hash, 3, itype, map, &ids, 0, true)
                            .unwrap()
                            .with_request_cookie(Some(cookie));
                    sync.handle_ledger_data(peer, reply, 125, &mut dst, &overlay)
                        .await
                        .unwrap();
                }
                continue;
            }
            if let Some(done) = sync.handle_fetch_event(ev, 130, &dst, &overlay).await {
                break done;
            }
        };

        // Verified cryptographically against header hashes AND pruned (not hydrated).
        assert_eq!(finished.state_map.root_hash(), fork_hdr.account_hash);
        assert_eq!(finished.tx_map.root_hash(), fork_hdr.tx_hash);
        assert!(
            !finished.state_map.is_complete(),
            "unchanged subtrees should remain pruned via Bonneville ExternalBase"
        );
        let (local_hits, _) = sync.fetch.local_lookup_stats();
        assert_eq!(
            local_hits, 0,
            "unchanged subtrees must be pruned by ExternalBase instead of hydrated via local_node_source"
        );

        // Persisting the pruned same-seq fork ledger stages its Bonneville delta without
        // evicting the active LCL, then `switch_lcl` installs it atomically.
        dst.store_acquired_ledger_with_base(
            finished.header.clone(),
            finished.state_map,
            finished.tx_map,
            finished.base.as_ref(),
        )
        .unwrap();
        let flat_root_before = dst.flat_state().unwrap().lock().unwrap().root_hash();
        assert_ne!(
            flat_root_before, fork_hdr.account_hash,
            "speculative same-seq acquisition must not evict active LCL before switch_lcl"
        );
        assert!(dst.has_executable_ledger(&fork_hdr.hash256()));
        assert!(dst
            .switch_lcl(fork_hdr.hash256(), fork_hdr.ledger_seq)
            .is_ok());
        let flat_root = dst.flat_state().unwrap().lock().unwrap().root_hash();
        assert_eq!(flat_root, fork_hdr.account_hash);

        overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn pruned_target_rolls_over_only_when_early_and_preserves_near_complete_sync() {
        let mut sync = SyncEngine::new();
        let active_hash = Hash256([0xA1; 32]);
        let live_hash = Hash256([0xB2; 32]);
        let active_hdr = LedgerHeader {
            ledger_seq: 1_000,
            ..Default::default()
        };
        let live_hdr = LedgerHeader {
            ledger_seq: 1_300, // 300 ledgers newer (> 240 pruning window)
            ..Default::default()
        };
        sync.pending_ledgers.insert(
            live_hash,
            PendingLedgerSync {
                ledger_seq: Some(1_300),
                stage: LedgerSyncStage::HeaderOnly {
                    header: Box::new(live_hdr),
                },
                last_request_ms: 10_000,
                attempts: 0,
                is_backfill: false,
            },
        );

        // 1. Near-complete fresh sync (>= 2M nodes applied) is NOT discarded even if
        //    4+ peers report ReNoLedger and target is >240 ledgers old.
        sync.pending_ledgers.insert(
            active_hash,
            PendingLedgerSync {
                ledger_seq: Some(1_000),
                stage: LedgerSyncStage::Active {
                    acq: 10,
                    header: Box::new(active_hdr.clone()),
                    queued_batches: VecDeque::new(),
                    started_ms: 1_000,
                    last_progress_ms: 10_000,
                    nodes_applied: PRUNED_PREEMPT_MAX_NODES,
                    has_state_base: false,
                },
                last_request_ms: 10_000,
                attempts: 0,
                is_backfill: false,
            },
        );
        for i in 1..=PRUNED_PREEMPT_MIN_PEERS {
            sync.no_ledger_peers
                .entry(10)
                .or_default()
                .insert(PeerId(i as u64));
        }
        sync.preempt_stalled_active(10_500);
        assert!(
            sync.pending_ledgers.contains_key(&active_hash),
            "near-complete sync must not be discarded when peers prune the target"
        );

        // 2. Early-stage sync (< 2M nodes applied) with 4+ ReNoLedger peers and age > 240
        //    rolls over immediately and clears its no_ledger_peers entry.
        if let Some(entry) = sync.pending_ledgers.get_mut(&active_hash) {
            if let LedgerSyncStage::Active { nodes_applied, .. } = &mut entry.stage {
                *nodes_applied = 50_000;
            }
        }
        sync.preempt_stalled_active(10_500);
        assert!(
            !sync.pending_ledgers.contains_key(&active_hash),
            "early-stage pruned target should roll over to live tip"
        );
        assert!(
            !sync.no_ledger_peers.contains_key(&10),
            "clear_slots_for_acq must clean up no_ledger_peers"
        );
    }

    #[tokio::test]
    async fn spoofed_acquire_ledger_seq_hint_does_not_reject_verified_header_or_penalize_peer() {
        let mut src = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("src genesis");
        let genesis = src.lcl_snapshot().unwrap().header;
        let hdr2 = src
            .close_ledger(&CloseLedgerRequest {
                parent_header: genesis,
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 120,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .unwrap();
        let snap2 = src.get_snapshot(&hdr2.hash256()).unwrap().unwrap();
        let hash2 = hdr2.hash256();

        let mut dst = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("dst genesis");
        let (pk, sk) = Seed::from_passphrase("spoofed-seq-hint-node")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (overlay, _rx) =
            OverlayManager::start(OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap()))
                .await
                .unwrap();

        let mut sync = SyncEngine::new();
        let honest_peer = PeerId(42);
        let untouched_peer = PeerId(43);

        // Start a non-backfill AcquireLedger with a spoofed u32::MAX sequence hint.
        sync.start_acquire_ledger(hash2, Some(u32::MAX), 100, &dst, &overlay)
            .await;

        let cookie = sync.alloc_cookie();
        sync.base_slots.insert(
            honest_peer,
            PeerSlot {
                request: cookie,
                hash: hash2,
                kind: PeerSlotKind::Base,
                sent_ms: 100,
                state: PeerSlotState::Sent,
            },
        );
        let reply = TMLedgerData::from_ledger_base(
            &snap2.header,
            Some(&snap2.state_map),
            Some(&snap2.tx_map),
            Some(cookie),
        )
        .unwrap();

        sync.handle_ledger_data(honest_peer, reply, 110, &mut dst, &overlay)
            .await
            .unwrap();

        // The LWR\0-verified header must be accepted with its authenticated ledger_seq (2).
        let entry = sync
            .pending_ledgers
            .get(&hash2)
            .expect("pending ledger entry");
        assert_eq!(entry.ledger_seq, Some(2));
        assert!(
            matches!(entry.stage, LedgerSyncStage::Active { .. }),
            "expected verified header to advance sync to Active, got {:?}",
            entry.stage
        );

        // The honest peer must not be stalled, backed off, or marked toxic.
        assert!(
            !sync.stalled_peers.contains_key(&honest_peer),
            "honest peer must not be marked stalled"
        );
        assert!(
            !sync.peer_model.is_backed_off(honest_peer, 110),
            "honest peer must not be penalized or backed off"
        );
        let ctx = PeerContext {
            overlay_rtt_ms: 10,
            seq_lag: 0.0,
            stalled: false,
            is_backfill: false,
        };
        assert!(
            sync.peer_model.score(honest_peer, ctx) >= sync.peer_model.score(untouched_peer, ctx),
            "honest peer score must not be degraded or marked toxic"
        );

        overlay.shutdown().await;
    }

    #[tokio::test]
    async fn single_u32_max_peer_status_does_not_pause_backfill_when_honest_peers_at_tip() {
        let mut src = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("src genesis");
        let mut headers = vec![src.lcl_snapshot().unwrap().header];
        for seq in 2..=5u32 {
            let hdr = src
                .close_ledger(&CloseLedgerRequest {
                    parent_header: headers.last().unwrap().clone(),
                    tx_set: TxSet::new(),
                    ordered_txs: Vec::new(),
                    close_time: 100 + seq * 10,
                    close_time_agreed: true,
                    close_time_resolution: 10,
                    consensus_fail: false,
                })
                .unwrap();
            headers.push(hdr);
        }

        let mut dst = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("dst genesis");
        let s5 = src.get_snapshot(&headers[4].hash256()).unwrap().unwrap();
        dst.store_acquired_ledger(s5.header.clone(), s5.state_map, s5.tx_map)
            .unwrap();
        dst.mark_validated(s5.header.hash256(), 5).unwrap();

        let (pk, sk) = Seed::from_passphrase("backfill-median-node")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (overlay, _rx) =
            OverlayManager::start(OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap()))
                .await
                .unwrap();

        let mut sync = SyncEngine::new();
        // Honest peers are at tip (seq 5), while a single untrusted peer reports u32::MAX.
        sync.peer_ledger_seqs.insert(PeerId(1), 5);
        sync.peer_ledger_seqs.insert(PeerId(2), 5);
        sync.peer_ledger_seqs.insert(PeerId(3), u32::MAX);

        sync.backfill_missing_ancestors(&s5.header, 100, &dst, &overlay)
            .await;

        let h4 = headers[3].hash256();
        assert!(
            sync.pending_ledgers.contains_key(&h4),
            "single u32::MAX peer must not pause ancestor backfill when honest peers are at tip"
        );
        assert_eq!(sync.pending_ledgers.get(&h4).unwrap().ledger_seq, Some(4));

        overlay.shutdown().await;
    }

    #[tokio::test]
    async fn hedged_tx_set_prefers_have_set_and_lowest_rtt_peers_and_deduplicates_replies() {
        use xrpl_overlay::messages::PeerMessage;
        use xrpl_overlay::OverlayEvent;

        let (local_pk, local_sk) = Seed::from_passphrase("hedged-txset-local")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (overlay, mut local_rx) = OverlayManager::start(OverlayConfig::new(
            local_pk,
            local_sk,
            "127.0.0.1:0".parse().unwrap(),
        ))
        .await
        .unwrap();
        let local_addr = overlay.local_addr();

        let mut peer_overlays = Vec::new();
        let mut peer_rxs = Vec::new();
        let mut peer_ids = Vec::new();
        for i in 0..3u8 {
            let (pk, sk) = Seed::from_passphrase(&format!("hedged-txset-peer-{i}"))
                .derive_node_keypair(KeyType::Secp256k1)
                .unwrap();
            let (p_ov, p_rx) =
                OverlayManager::start(OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap()))
                    .await
                    .unwrap();
            p_ov.connect(local_addr).await.unwrap();
            let pid = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                while let Some(ev) = local_rx.recv().await {
                    if let OverlayEvent::PeerConnected(info) = ev {
                        return info.id;
                    }
                }
                panic!("local overlay closed before peer connected");
            })
            .await
            .expect("peer connect timeout");
            peer_overlays.push(p_ov);
            peer_rxs.push(p_rx);
            peer_ids.push(pid);
        }

        let [peer_have, peer_fast, peer_slow] = [peer_ids[0], peer_ids[1], peer_ids[2]];
        let mut sync = SyncEngine::new();
        for (pid, rtt) in [(peer_have, 80u64), (peer_fast, 12u64), (peer_slow, 60u64)] {
            sync.on_peer_connected(pid, ProtocolVersion::V2_3, Some(100));
            sync.peer_rtt_ms.insert(pid, rtt);
        }

        // Build a real multi-level TxSet (>16 leaves so root + children take 2 rounds).
        let mut src_map = SHAMap::new(SHAMapKind::TransactionNoMeta);
        for i in 0..24u8 {
            src_map.insert_tx(vec![0xA0 + i; 32]).unwrap();
        }
        src_map.set_immutable();
        let tx_set_hash = src_map.root_hash256();

        // Announce TMHaveSet(TsHave) from `peer_have` BEFORE acquisition starts.
        sync.record_have_tx_set(tx_set_hash, peer_have);
        sync.start_acquire_tx_set(tx_set_hash, 1_000, &overlay)
            .await;

        // Helper to pop the next GetLedger(LiTsCandidate) from a peer's event stream.
        async fn next_tx_set_req(
            rx: &mut xrpl_overlay::OverlayEventReceiver,
        ) -> Option<TMGetLedger> {
            tokio::time::timeout(std::time::Duration::from_millis(400), async {
                while let Some(ev) = rx.recv().await {
                    if let OverlayEvent::Message {
                        message: PeerMessage::GetLedger(req),
                        ..
                    } = ev
                    {
                        if req.itype == TMLedgerInfoType::LiTsCandidate {
                            return Some(req);
                        }
                    }
                }
                None
            })
            .await
            .ok()
            .flatten()
        }

        let req_have = next_tx_set_req(&mut peer_rxs[0])
            .await
            .expect("TMHaveSet peer must be queried in initial 2-peer hedge");
        let req_fast = next_tx_set_req(&mut peer_rxs[1])
            .await
            .expect("lowest-RTT fallback peer must be queried in initial 2-peer hedge");
        let req_slow = next_tx_set_req(&mut peer_rxs[2]).await;
        assert!(
            req_slow.is_none(),
            "slower non-HaveSet peer should not be queried in initial 2-peer hedge"
        );

        let mut dst = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("dst genesis");

        // Reply from `peer_fast` with ONLY the root inner node (depth 0) so the TxSet stays
        // pending for round 2 while advancing `frontier_gen`.
        let root_only_req = TMGetLedger {
            query_depth: Some(0),
            ..req_fast.clone()
        };
        let reply_fast = SyncEngine::reply_from_map(tx_set_hash, 0, &src_map, &root_only_req, true);
        let res = sync
            .handle_ledger_data(peer_fast, reply_fast, 1_015, &mut dst, &overlay)
            .await
            .unwrap();
        assert!(
            res.is_none(),
            "root-only reply should not complete 24-tx set"
        );

        let attempts_after_round1 = sync.pending_tx_sets.get(&tx_set_hash).unwrap().attempts;

        // Now deliver `peer_have`'s late duplicate hedged reply for the same root node!
        let dup_root_req = TMGetLedger {
            query_depth: Some(0),
            ..req_have.clone()
        };
        let reply_dup = SyncEngine::reply_from_map(tx_set_hash, 0, &src_map, &dup_root_req, true);
        let res_dup = sync
            .handle_ledger_data(peer_have, reply_dup, 1_045, &mut dst, &overlay)
            .await
            .unwrap();
        assert!(res_dup.is_none());

        let entry = sync.pending_tx_sets.get(&tx_set_hash).unwrap();
        assert_eq!(
            sync.nodes_unused_total, 0,
            "duplicate hedged reply must not inflate nodes_unused_total"
        );
        assert!(
            !entry.failed_peers.contains(&peer_have),
            "late duplicate hedged reply must not falsely mark peer_have as failed"
        );
        assert_eq!(
            entry.attempts, attempts_after_round1,
            "late duplicate hedged reply must not burn attempts or trigger spurious retry"
        );

        // Complete the TxSet by answering all remaining requests across rounds/peers.
        let mut completed = None;
        let mut last_reply = None;
        for _round in 0..4 {
            if completed.is_some() {
                break;
            }
            for (idx, pid) in [
                (0usize, peer_have),
                (1usize, peer_fast),
                (2usize, peer_slow),
            ] {
                while let Some(r2_req) = next_tx_set_req(&mut peer_rxs[idx]).await {
                    let r2_reply =
                        SyncEngine::reply_from_map(tx_set_hash, 0, &src_map, &r2_req, true);
                    last_reply = Some(r2_reply.clone());
                    if let Some(done) = sync
                        .handle_ledger_data(pid, r2_reply, 1_060, &mut dst, &overlay)
                        .await
                        .unwrap()
                    {
                        completed = Some(done);
                        break;
                    }
                }
                if completed.is_some() {
                    break;
                }
            }
        }
        assert!(
            matches!(completed, Some(CompletedSync::TxSet(ref ts)) if ts.id() == tx_set_hash),
            "expected completed TxSet with matching root hash"
        );
        assert!(!sync.pending_tx_sets.contains_key(&tx_set_hash));

        // Delivering a late duplicate reply after completion must also be cleanly ignored.
        let late_after_complete = sync
            .handle_ledger_data(
                peer_slow,
                last_reply.expect("round 2 reply"),
                1_080,
                &mut dst,
                &overlay,
            )
            .await
            .unwrap();
        assert!(late_after_complete.is_none());
        assert_eq!(sync.nodes_unused_total, 0);

        for p_ov in peer_overlays {
            p_ov.shutdown().await;
        }
        overlay.shutdown().await;
    }

    #[tokio::test]
    async fn hedged_tx_set_invalid_non_empty_reply_on_current_frontier_marks_peer_failed_and_fails_over(
    ) {
        use xrpl_overlay::messages::PeerMessage;
        use xrpl_overlay::OverlayEvent;

        let (local_pk, local_sk) = Seed::from_passphrase("hedged-bad-reply-local")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (overlay, mut local_rx) = OverlayManager::start(OverlayConfig::new(
            local_pk,
            local_sk,
            "127.0.0.1:0".parse().unwrap(),
        ))
        .await
        .unwrap();
        let local_addr = overlay.local_addr();

        let mut peer_overlays = Vec::new();
        let mut peer_rxs = Vec::new();
        let mut peer_ids = Vec::new();
        for i in 0..3u8 {
            let (pk, sk) = Seed::from_passphrase(&format!("hedged-bad-reply-peer-{i}"))
                .derive_node_keypair(KeyType::Secp256k1)
                .unwrap();
            let (p_ov, p_rx) =
                OverlayManager::start(OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap()))
                    .await
                    .unwrap();
            p_ov.connect(local_addr).await.unwrap();
            let pid = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                while let Some(ev) = local_rx.recv().await {
                    if let OverlayEvent::PeerConnected(info) = ev {
                        return info.id;
                    }
                }
                panic!("local_rx closed");
            })
            .await
            .expect("peer connect timeout");
            peer_overlays.push(p_ov);
            peer_rxs.push(p_rx);
            peer_ids.push(pid);
        }

        let [peer_bad, peer_good, peer_standby] = [peer_ids[0], peer_ids[1], peer_ids[2]];
        let mut sync = SyncEngine::new();
        for (pid, rtt) in [
            (peer_bad, 100u64),
            (peer_good, 200u64),
            (peer_standby, 300u64),
        ] {
            sync.on_peer_connected(pid, ProtocolVersion::V2_3, Some(100));
            sync.peer_rtt_ms.insert(pid, rtt);
        }

        let mut src_map = SHAMap::new(SHAMapKind::TransactionNoMeta);
        for i in 0..24u8 {
            src_map.insert_tx(vec![0xB0 + i; 32]).unwrap();
        }
        src_map.set_immutable();
        let tx_set_hash = src_map.root_hash256();

        sync.record_have_tx_set(tx_set_hash, peer_bad);
        sync.start_acquire_tx_set(tx_set_hash, 1_000, &overlay)
            .await;

        async fn next_tx_set_req(
            rx: &mut xrpl_overlay::OverlayEventReceiver,
        ) -> Option<TMGetLedger> {
            tokio::time::timeout(std::time::Duration::from_millis(400), async {
                while let Some(ev) = rx.recv().await {
                    if let OverlayEvent::Message {
                        message: PeerMessage::GetLedger(req),
                        ..
                    } = ev
                    {
                        if req.itype == TMLedgerInfoType::LiTsCandidate {
                            return Some(req);
                        }
                    }
                }
                None
            })
            .await
            .ok()
            .flatten()
        }

        let req_bad = next_tx_set_req(&mut peer_rxs[0])
            .await
            .expect("peer_bad should receive initial hedged request");
        let _req_good = next_tx_set_req(&mut peer_rxs[1])
            .await
            .expect("peer_good should receive initial hedged request");
        assert!(
            next_tx_set_req(&mut peer_rxs[2]).await.is_none(),
            "peer_standby must not receive initial hedged request"
        );

        let mut dst = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
            .expect("dst genesis");

        // peer_bad replies immediately on frontier_gen 0 with a non-empty malformed node
        // before peer_good responds.
        let bad_reply = TMLedgerData {
            ledger_hash: tx_set_hash,
            ledger_seq: 0,
            info_type: TMLedgerInfoType::LiTsCandidate,
            nodes: vec![xrpl_overlay::TMLedgerNode {
                nodedata: vec![0xDE, 0xAD, 0xBE, 0xEF],
                nodeid: Some(vec![0u8; 33]),
                id: None,
                depth: None,
            }],
            request_cookie: req_bad.request_cookie.and_then(|c| u32::try_from(c).ok()),
            error: None,
        };
        let rtt_before = sync.peer_rtt_ms.get(&peer_bad).copied();
        let res = sync
            .handle_ledger_data(peer_bad, bad_reply, 1_005, &mut dst, &overlay)
            .await
            .unwrap();
        assert!(res.is_none());

        let entry = sync.pending_tx_sets.get(&tx_set_hash).unwrap();
        assert!(
            entry.failed_peers.contains(&peer_bad),
            "malformed non-empty reply on current frontier must mark peer_bad as failed"
        );
        assert_eq!(
            sync.peer_rtt_ms.get(&peer_bad).copied(),
            rtt_before,
            "malformed reply must not update peer_bad RTT"
        );
        assert!(
            next_tx_set_req(&mut peer_rxs[2]).await.is_some(),
            "immediate failover must dispatch TxSet request to standby peer"
        );

        for p_ov in peer_overlays {
            p_ov.shutdown().await;
        }
        overlay.shutdown().await;
    }

    #[tokio::test]
    async fn hedged_tx_set_falls_back_to_two_lowest_rtt_converged_peers() {
        use xrpl_overlay::messages::PeerMessage;
        use xrpl_overlay::OverlayEvent;

        let (local_pk, local_sk) = Seed::from_passphrase("hedged-fallback-local")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (overlay, mut local_rx) = OverlayManager::start(OverlayConfig::new(
            local_pk,
            local_sk,
            "127.0.0.1:0".parse().unwrap(),
        ))
        .await
        .unwrap();
        let local_addr = overlay.local_addr();

        let mut peer_overlays = Vec::new();
        let mut peer_rxs = Vec::new();
        let mut peer_ids = Vec::new();
        for i in 0..3u8 {
            let (pk, sk) = Seed::from_passphrase(&format!("hedged-fallback-peer-{i}"))
                .derive_node_keypair(KeyType::Secp256k1)
                .unwrap();
            let (p_ov, p_rx) =
                OverlayManager::start(OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap()))
                    .await
                    .unwrap();
            p_ov.connect(local_addr).await.unwrap();
            let pid = tokio::time::timeout(std::time::Duration::from_secs(3), async {
                while let Some(ev) = local_rx.recv().await {
                    if let OverlayEvent::PeerConnected(info) = ev {
                        return info.id;
                    }
                }
                panic!("local overlay closed");
            })
            .await
            .expect("peer connect timeout");
            peer_overlays.push(p_ov);
            peer_rxs.push(p_rx);
            peer_ids.push(pid);
        }

        let mut sync = SyncEngine::new();
        // No TMHaveSet announcements; peers have distinct RTTs (95ms, 10ms, 22ms).
        for (pid, rtt) in [
            (peer_ids[0], 95u64),
            (peer_ids[1], 10u64),
            (peer_ids[2], 22u64),
        ] {
            sync.on_peer_connected(pid, ProtocolVersion::V2_3, Some(100));
            sync.peer_rtt_ms.insert(pid, rtt);
        }

        let tx_set_hash = Hash256([0x77; 32]);
        sync.start_acquire_tx_set(tx_set_hash, 1_000, &overlay)
            .await;

        async fn got_req(rx: &mut xrpl_overlay::OverlayEventReceiver) -> bool {
            tokio::time::timeout(std::time::Duration::from_millis(350), async {
                while let Some(ev) = rx.recv().await {
                    if let OverlayEvent::Message {
                        message: PeerMessage::GetLedger(req),
                        ..
                    } = ev
                    {
                        if req.itype == TMLedgerInfoType::LiTsCandidate {
                            return true;
                        }
                    }
                }
                false
            })
            .await
            .unwrap_or(false)
        }

        assert!(
            !got_req(&mut peer_rxs[0]).await,
            "95ms slowest peer should not be picked over 10ms/22ms peers"
        );
        assert!(
            got_req(&mut peer_rxs[1]).await,
            "10ms lowest-RTT peer must be queried"
        );
        assert!(
            got_req(&mut peer_rxs[2]).await,
            "22ms second-lowest-RTT peer must be queried"
        );

        for p_ov in peer_overlays {
            p_ov.shutdown().await;
        }
        overlay.shutdown().await;
    }

    #[test]
    fn record_peer_rtt_is_overflow_free_at_u64_max() {
        let mut sync = SyncEngine::new();
        let peer = PeerId(99);
        sync.record_peer_rtt(peer, u64::MAX);
        assert_eq!(sync.peer_rtt_ms.get(&peer), Some(&u64::MAX));
        sync.record_peer_rtt(peer, u64::MAX);
        assert_eq!(sync.peer_rtt_ms.get(&peer), Some(&u64::MAX));
        sync.record_peer_rtt(peer, 0);
        assert_eq!(
            sync.peer_rtt_ms.get(&peer),
            Some(&((u128::from(u64::MAX) * 3 / 4) as u64))
        );
    }

    #[test]
    fn bonneville_external_base_below_tip_does_not_prune_tip_only_subtrees() {
        let dir = std::env::temp_dir().join(format!(
            "xrpl-sync-fork-below-tip-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = crate::config::ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        let hdr1 = mgr.lcl_snapshot().unwrap().header;
        let state1 = mgr.lcl_snapshot().unwrap().state_map;

        // Seq 2: add leaf K = V1.
        let mut key_k = [0xAAu8; 32];
        key_k[0] = 0xE0;
        let mut state2 = state1.snapshot();
        state2.insert(key_k, vec![0x11u8; 32]).unwrap();
        state2.set_immutable();
        let mut tx2 = SHAMap::new(SHAMapKind::TransactionWithMeta);
        tx2.set_immutable();
        let mut hdr2 = LedgerHeader {
            ledger_seq: 2,
            parent_hash: hdr1.hash,
            account_hash: state2.root_hash(),
            tx_hash: tx2.root_hash(),
            close_time: 120,
            close_time_resolution: 10,
            ..LedgerHeader::default()
        };
        hdr2.update_hash();
        mgr.store_acquired_ledger(hdr2.clone(), state2.clone(), tx2)
            .unwrap();

        // Seq 3 (tip): modify leaf K = V2. Now tip (seq 3) and base (seq 2) differ at K's subtree.
        let mut state3 = state2.snapshot();
        state3.update(key_k, vec![0x22u8; 32]).unwrap();
        state3.set_immutable();
        let mut tx3 = SHAMap::new(SHAMapKind::TransactionWithMeta);
        tx3.set_immutable();
        let mut hdr3 = LedgerHeader {
            ledger_seq: 3,
            parent_hash: hdr2.hash,
            account_hash: state3.root_hash(),
            tx_hash: tx3.root_hash(),
            close_time: 130,
            close_time_resolution: 10,
            ..LedgerHeader::default()
        };
        hdr3.update_hash();
        mgr.store_acquired_ledger(hdr3.clone(), state3.clone(), tx3)
            .unwrap();

        // When recovering a fork ledger at target_seq = 2 (< tip_seq = 3) whose subtree at
        // nibble 0xE matches tip_seq = 3 (K = V2) but NOT base_seq = 2 (K = V1),
        // `bonneville_external_base(&mgr, 2)` must NOT prune that subtree.
        let ext = SyncEngine::bonneville_external_base(&mgr, 2).expect("retained base seq 2");
        let flat = mgr.flat_state().unwrap();
        let (nibble_path, tip_slot_hash, base_slot_hash) = {
            let g = flat.lock().unwrap();
            let mut p = [0u8; 32];
            p[0] = 0xE0;
            (
                p,
                g.slot_hash_at(3, 1, &p).expect("tip slot at nibble 0xE"),
                g.slot_hash_at(2, 1, &p).expect("base slot at nibble 0xE"),
            )
        };
        assert_ne!(tip_slot_hash, base_slot_hash);
        assert!(
            !ext(1, &nibble_path, &tip_slot_hash),
            "must not prune subtree matching only tip_seq when fetching target_seq < tip_seq"
        );

        // And committing a fork ledger at seq 2 with K = V2 (using state3's state) must succeed.
        let mut fork2_tx = SHAMap::new(SHAMapKind::TransactionWithMeta);
        fork2_tx.set_immutable();
        let mut fork2_hdr = LedgerHeader {
            ledger_seq: 2,
            parent_hash: hdr1.hash,
            account_hash: state3.root_hash(),
            tx_hash: fork2_tx.root_hash(),
            close_time: 121,
            close_time_resolution: 10,
            ..LedgerHeader::default()
        };
        fork2_hdr.update_hash();
        mgr.store_acquired_ledger(fork2_hdr, state3, fork2_tx)
            .unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bonneville_external_base_prunes_multi_ledger_gap_backfill_against_tip() {
        let dir = std::env::temp_dir().join(format!(
            "xrpl-sync-gap-backfill-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = crate::config::ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        let hdr1 = mgr.lcl_snapshot().unwrap().header;
        let state1 = mgr.lcl_snapshot().unwrap().state_map;

        // Commit seq 2 with leaf K = V1.
        let mut key_k = [0xAAu8; 32];
        key_k[0] = 0xE0;
        let mut state2 = state1.snapshot();
        state2.insert(key_k, vec![0x11u8; 32]).unwrap();
        state2.set_immutable();
        let mut tx2 = SHAMap::new(SHAMapKind::TransactionWithMeta);
        tx2.set_immutable();
        let mut hdr2 = LedgerHeader {
            ledger_seq: 2,
            parent_hash: hdr1.hash,
            account_hash: state2.root_hash(),
            tx_hash: tx2.root_hash(),
            close_time: 120,
            close_time_resolution: 10,
            ..LedgerHeader::default()
        };
        hdr2.update_hash();
        mgr.store_acquired_ledger(hdr2.clone(), state2.clone(), tx2)
            .unwrap();

        // Jump straight to seq 5 (leaving a multi-ledger gap at seqs 3 and 4) with leaf K = V2.
        let mut state5 = state2.snapshot();
        state5.update(key_k, vec![0x22u8; 32]).unwrap();
        state5.set_immutable();
        let mut tx5 = SHAMap::new(SHAMapKind::TransactionWithMeta);
        tx5.set_immutable();
        let mut hdr5 = LedgerHeader {
            ledger_seq: 5,
            parent_hash: [0x44u8; 32],
            account_hash: state5.root_hash(),
            tx_hash: tx5.root_hash(),
            close_time: 150,
            close_time_resolution: 10,
            ..LedgerHeader::default()
        };
        hdr5.update_hash();
        mgr.store_acquired_ledger(hdr5, state5, tx5).unwrap();

        let flat = mgr.flat_state().unwrap();
        let (nibble_path, tip_slot_hash) = {
            let g = flat.lock().unwrap();
            assert_eq!(g.latest_seq(), 5);
            assert!(g.root_at(3).is_none());
            assert!(g.root_at(4).is_none());
            let mut p = [0x00u8; 32];
            p[0] = 0xE0;
            (p, g.slot_hash_at(5, 1, &p).expect("tip slot at nibble 0xE"))
        };

        // Seq 4 has neither seq 4 nor parent seq 3 retained in Bonneville, yet
        // `bonneville_external_base` must still prune against tip (seq 5) instead of
        // returning `None` and triggering full-tree hydration.
        let ext4 = SyncEngine::bonneville_external_base(&mgr, 4)
            .expect("multi-ledger gap backfill must still prune against tip_seq");
        assert!(
            ext4(1, &nibble_path, &tip_slot_hash),
            "gap backfill without retained base_seq should prune subtrees matching tip_seq"
        );

        // Seq 3 has parent seq 2 retained, so it must still require matching both tip and seq 2.
        let ext3 = SyncEngine::bonneville_external_base(&mgr, 3)
            .expect("gap edge with retained parent seq 2");
        assert!(
            !ext3(1, &nibble_path, &tip_slot_hash),
            "when parent seq 2 is retained, must not prune tip-only subtree that differs from seq 2"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn oversized_candidate_tx_set_is_remembered_and_not_reacquired() {
        use xrpl_crypto::{KeyType, Seed};
        use xrpl_overlay::{OverlayConfig, OverlayManager};

        let (local_pk, local_sk) = Seed::from_passphrase("oversized-txset-local")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (overlay, _local_rx) = OverlayManager::start(OverlayConfig::new(
            local_pk,
            local_sk,
            "127.0.0.1:0".parse().unwrap(),
        ))
        .await
        .unwrap();

        let dir = std::env::temp_dir().join(format!(
            "xrpl-sync-oversized-txset-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = crate::config::ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();

        // Build a valid candidate TxSet exceeding MAX_CANDIDATE_TX_SET_BYTES:
        // (MAX_CANDIDATE_TX_SET_BYTES / 1 MiB + 1) leaves of 1 MiB each.
        let leaf_len = 1024 * 1024;
        let leaf_count = (MAX_CANDIDATE_TX_SET_BYTES / leaf_len) + 1;
        let mut src_map = SHAMap::new(SHAMapKind::TransactionNoMeta);
        for i in 0..leaf_count {
            let b = i as u8;
            let mut payload = vec![b; leaf_len];
            payload[0] = b;
            payload[1] = b.wrapping_mul(7);
            src_map.insert_tx(payload).unwrap();
        }
        src_map.set_immutable();
        let tx_set_hash = src_map.root_hash256();

        let mut sync = SyncEngine::new();
        let peer_id = PeerId(42);
        sync.start_acquire_tx_set(tx_set_hash, 1_000, &overlay)
            .await;
        assert!(sync.pending_tx_sets.contains_key(&tx_set_hash));

        // Feed missing nodes in bounded chunks (16 node IDs per reply) so the oversized
        // TxSet arrives across multiple rounds, verifying incremental leaf_count/leaf_bytes
        // tracking on intermediate rounds and eventual abort once 64 MiB is exceeded.
        let mut saw_intermediate_leaves = false;
        let mut cookie = 100u32;
        let mut now_ms = 1_000u64;
        for _round in 0..32 {
            let Some(entry) = sync.pending_tx_sets.get_mut(&tx_set_hash) else {
                break;
            };
            if entry.leaf_count > 0 {
                assert_eq!(entry.leaf_bytes, entry.leaf_count * leaf_len);
                saw_intermediate_leaves = true;
            }
            let missing: Vec<xrpl_shamap::SHAMapNodeID> = entry
                .map
                .missing_nodes(16)
                .into_iter()
                .map(|(id, _)| id)
                .collect();
            assert!(!missing.is_empty());
            cookie += 1;
            now_ms += 10;
            let fgen = entry.frontier_gen;
            entry.in_flight_requests.insert(
                cookie,
                TxSetInFlight {
                    peer: peer_id,
                    sent_ms: now_ms,
                    frontier_gen: fgen,
                },
            );
            let reply = TMLedgerData::from_shamap_nodes(
                tx_set_hash,
                0,
                TMLedgerInfoType::LiTsCandidate,
                &src_map,
                &missing,
                0,
                true,
            )
            .unwrap()
            .with_request_cookie(Some(cookie));
            assert!(sync
                .handle_ledger_data(peer_id, reply, now_ms + 5, &mut mgr, &overlay)
                .await
                .unwrap()
                .is_none());
        }

        assert!(
            saw_intermediate_leaves,
            "expected at least one intermediate reply with incrementally tracked leaves"
        );
        // Must have aborted, removed from pending_tx_sets, and remembered in rejected set.
        assert!(!sync.pending_tx_sets.contains_key(&tx_set_hash));
        assert!(sync.rejected_oversized_tx_sets.contains(&tx_set_hash));

        // Subsequent acquisition attempts for the same oversized hash must be skipped immediately.
        let sent_before = sync.sent_get_ledger_count();
        sync.start_acquire_tx_set(tx_set_hash, 2_000, &overlay)
            .await;
        assert!(
            !sync.pending_tx_sets.contains_key(&tx_set_hash),
            "rejected oversized TxSet must not be re-added to pending_tx_sets"
        );
        assert_eq!(sync.sent_get_ledger_count(), sent_before);

        // Verify FIFO cap of MAX_REJECTED_OVERSIZED_TX_SETS (256).
        for idx in 0..300u32 {
            let h = Hash256(xrpl_crypto::sha512_half(&idx.to_be_bytes()));
            sync.record_rejected_oversized_tx_set(h);
        }
        assert_eq!(
            sync.rejected_oversized_tx_sets.len(),
            MAX_REJECTED_OVERSIZED_TX_SETS
        );
        assert_eq!(
            sync.rejected_oversized_tx_sets_order.len(),
            MAX_REJECTED_OVERSIZED_TX_SETS
        );
        assert!(
            !sync.rejected_oversized_tx_sets.contains(&tx_set_hash),
            "oldest rejected hash should be FIFO-evicted once cap is exceeded"
        );

        overlay.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
