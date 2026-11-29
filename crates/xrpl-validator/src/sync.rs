//! Overlay `TMGetLedger` / `TMLedgerData` server, `TxSet` acquisition,
//! active ledger catchup, ancestor backfill, and `WrongLedger` fork recovery.

use std::collections::{HashMap, HashSet};

use tracing::{debug, info, warn};
use xrpl_consensus::TxSet;
use xrpl_crypto::Hash256;
use xrpl_overlay::handshake::ProtocolVersion;
use xrpl_overlay::messages::{TMLedgerData, TMLedgerInfoType, TMLedgerType, TMReplyError};
use xrpl_overlay::{OverlayHandle, PeerId, TMGetLedger};
use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind};

use crate::error::ValidatorError;
use crate::ledger_store::LedgerManager;

const SYNC_RETRY_INTERVAL_MS: u64 = 1_200;
const SYNC_MAX_MISSING_BATCH: usize = 64;
const SYNC_MAX_ATTEMPTS: u32 = 32;
const MAX_PENDING_SYNCS: usize = 64;
/// Nodes asked in one `TMGetLedger` while acquiring a ledger.
const SYNC_FETCH_BATCH: usize = 256;
/// One outstanding node request per peer. Parallelism is across peers. A second
/// request per peer stacked fat replies on the single-threaded apply path.
const SYNC_INFLIGHT_PER_PEER: usize = 1;
/// How long a node request may sit unanswered before its ids can be asked again.
/// The 1.2s header retry is shorter than applying a depth-3 reply, so using it
/// here re-asked nodes that were already in flight. This is a stall, not a pace.
const SYNC_FETCH_STALL_MS: u64 = 8_000;
/// `query_depth` sent with a node batch. Depth 3 on a 256-id ask fills the
/// peer's 8,192-node reply cap and pegs apply. Depth 1 returns the asked nodes
/// plus their children, which this loop can apply and then ask again.
const SYNC_FETCH_DEPTH: u32 = 1;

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
    AwaitingBase,
    FetchingNodes {
        header: Box<LedgerHeader>,
        state_map: SHAMap,
        tx_map: SHAMap,
    },
}

#[derive(Debug)]
struct InflightGetLedger {
    peer: PeerId,
    ids: Vec<[u8; 33]>,
    sent_ms: u64,
}

#[derive(Debug)]
struct PendingLedgerSync {
    ledger_seq: Option<u32>,
    stage: LedgerSyncStage,
    last_request_ms: u64,
    attempts: u32,
    /// Batches already asked of a peer and not yet answered or expired.
    in_flight: Vec<InflightGetLedger>,
}

#[derive(Debug)]
struct PendingTxSetSync {
    map: SHAMap,
    last_request_ms: u64,
    attempts: u32,
}

/// Coordinates inbound `TMGetLedger` serving and outbound `TxSet` / `LedgerSnapshot` syncing.
#[derive(Debug)]
pub struct SyncEngine {
    next_cookie: u32,
    pending_ledgers: HashMap<Hash256, PendingLedgerSync>,
    pending_tx_sets: HashMap<Hash256, PendingTxSetSync>,
    peer_versions: HashMap<PeerId, ProtocolVersion>,
    peer_ledger_seqs: HashMap<PeerId, u32>,
    sent_get_ledger_count: u64,
}

impl Default for SyncEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncEngine {
    /// Creates an empty [`SyncEngine`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_cookie: 1,
            pending_ledgers: HashMap::new(),
            pending_tx_sets: HashMap::new(),
            peer_versions: HashMap::new(),
            peer_ledger_seqs: HashMap::new(),
            sent_get_ledger_count: 0,
        }
    }

    /// Returns `(pending_ledgers_count, pending_tx_sets_count)`.
    #[must_use]
    pub fn pending_counts(&self) -> (usize, usize) {
        (self.pending_ledgers.len(), self.pending_tx_sets.len())
    }

    /// Returns the total count of outbound `TMGetLedger` requests sent.
    #[must_use]
    pub const fn sent_get_ledger_count(&self) -> u64 {
        self.sent_get_ledger_count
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

    /// Removes peer tracking metadata on disconnect.
    pub fn on_peer_disconnected(&mut self, peer_id: PeerId) {
        self.peer_versions.remove(&peer_id);
        self.peer_ledger_seqs.remove(&peer_id);
        for entry in self.pending_ledgers.values_mut() {
            entry.in_flight.retain(|req| req.peer != peer_id);
        }
    }

    fn alloc_cookie(&mut self) -> u32 {
        let c = self.next_cookie;
        self.next_cookie = self.next_cookie.wrapping_add(1).max(1);
        c
    }

    /// Serves an inbound [`TMGetLedger`] request from local [`LedgerManager`] state.
    pub fn build_get_ledger_reply(
        &self,
        peer_id: PeerId,
        req: &TMGetLedger,
        ledger_mgr: &mut LedgerManager,
    ) -> TMLedgerData {
        let cookie = req.request_cookie.map(|c| c as u32);
        let fallback_hash = req.ledger_hash.unwrap_or(Hash256::ZERO);
        let fallback_seq = req.ledger_seq.unwrap_or(0);

        if let Err(e) = req.validate() {
            debug!(?peer_id, error = %e, "invalid TMGetLedger request");
            return TMLedgerData {
                ledger_hash: fallback_hash,
                ledger_seq: fallback_seq,
                info_type: req.itype,
                nodes: Vec::new(),
                request_cookie: cookie,
                error: Some(TMReplyError::ReBadRequest),
            };
        }

        let use_v2_3 = self
            .peer_versions
            .get(&peer_id)
            .is_some_and(|v| *v >= ProtocolVersion::V2_3);

        if req.itype == TMLedgerInfoType::LiTsCandidate {
            let Some(tx_set_hash) = req.ledger_hash else {
                return TMLedgerData {
                    ledger_hash: Hash256::ZERO,
                    ledger_seq: 0,
                    info_type: TMLedgerInfoType::LiTsCandidate,
                    nodes: Vec::new(),
                    request_cookie: cookie,
                    error: Some(TMReplyError::ReBadRequest),
                };
            };
            let Some(tx_set) = ledger_mgr.get_tx_set_cached(&tx_set_hash) else {
                return TMLedgerData {
                    ledger_hash: tx_set_hash,
                    ledger_seq: 0,
                    info_type: TMLedgerInfoType::LiTsCandidate,
                    nodes: Vec::new(),
                    request_cookie: cookie,
                    error: Some(TMReplyError::ReNoLedger),
                };
            };
            let Ok(node_ids) = req.parsed_node_ids() else {
                return TMLedgerData {
                    ledger_hash: tx_set_hash,
                    ledger_seq: 0,
                    info_type: TMLedgerInfoType::LiTsCandidate,
                    nodes: Vec::new(),
                    request_cookie: cookie,
                    error: Some(TMReplyError::ReBadRequest),
                };
            };
            let depth = req.query_depth.unwrap_or(0);
            return match TMLedgerData::from_shamap_nodes(
                tx_set_hash,
                0,
                TMLedgerInfoType::LiTsCandidate,
                tx_set.shamap(),
                &node_ids,
                depth,
                use_v2_3,
            ) {
                Ok(data) => data.with_request_cookie(cookie),
                Err(_) => TMLedgerData {
                    ledger_hash: tx_set_hash,
                    ledger_seq: 0,
                    info_type: TMLedgerInfoType::LiTsCandidate,
                    nodes: Vec::new(),
                    request_cookie: cookie,
                    error: Some(TMReplyError::ReNoNode),
                },
            };
        }

        let snap_opt = if let Some(hash) = req.ledger_hash {
            ledger_mgr.get_snapshot(&hash).ok().flatten()
        } else if let Some(seq) = req.ledger_seq {
            ledger_mgr.get_snapshot_by_seq(seq).ok().flatten()
        } else if req.ltype == Some(TMLedgerType::LtClosed) {
            ledger_mgr.lcl_snapshot().ok()
        } else {
            None
        };

        let Some(snap) = snap_opt else {
            return TMLedgerData {
                ledger_hash: fallback_hash,
                ledger_seq: fallback_seq,
                info_type: req.itype,
                nodes: Vec::new(),
                request_cookie: cookie,
                error: Some(TMReplyError::ReNoLedger),
            };
        };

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
                Err(_) => TMLedgerData {
                    ledger_hash: hash,
                    ledger_seq: seq,
                    info_type: TMLedgerInfoType::LiBase,
                    nodes: Vec::new(),
                    request_cookie: cookie,
                    error: Some(TMReplyError::ReNoLedger),
                },
            },
            TMLedgerInfoType::LiAsNode | TMLedgerInfoType::LiTxNode => {
                let Ok(node_ids) = req.parsed_node_ids() else {
                    return TMLedgerData {
                        ledger_hash: hash,
                        ledger_seq: seq,
                        info_type: req.itype,
                        nodes: Vec::new(),
                        request_cookie: cookie,
                        error: Some(TMReplyError::ReBadRequest),
                    };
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
                    Err(_) => TMLedgerData {
                        ledger_hash: hash,
                        ledger_seq: seq,
                        info_type: req.itype,
                        nodes: Vec::new(),
                        request_cookie: cookie,
                        error: Some(TMReplyError::ReNoNode),
                    },
                }
            }
            TMLedgerInfoType::LiTsCandidate => unreachable!(),
        }
    }

    /// Initiates acquisition of a candidate [`TxSet`] if not already pending.
    pub async fn start_acquire_tx_set(
        &mut self,
        tx_set_hash: Hash256,
        now_ms: u64,
        overlay: &OverlayHandle,
    ) {
        if self.pending_tx_sets.contains_key(&tx_set_hash)
            || tx_set_hash.is_zero()
            || self.pending_tx_sets.len() >= MAX_PENDING_SYNCS
        {
            return;
        }
        let map = SHAMap::new_syncing(SHAMapKind::TransactionNoMeta, tx_set_hash.0);
        self.pending_tx_sets.insert(
            tx_set_hash,
            PendingTxSetSync {
                map,
                last_request_ms: now_ms,
                attempts: 0,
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
        if ledger_hash.is_zero()
            || ledger_mgr.has_ledger(&ledger_hash)
            || self.pending_ledgers.contains_key(&ledger_hash)
            || self.pending_ledgers.len() >= MAX_PENDING_SYNCS
        {
            return;
        }
        self.pending_ledgers.insert(
            ledger_hash,
            PendingLedgerSync {
                ledger_seq,
                stage: LedgerSyncStage::AwaitingBase,
                last_request_ms: now_ms,
                attempts: 0,
                in_flight: Vec::new(),
            },
        );
        self.send_ledger_requests(ledger_hash, now_ms, overlay)
            .await;
    }

    /// Walks backward from `tip` through locally present ledgers and initiates
    /// `AcquireLedger` for the nearest missing ancestor so skipped intermediate
    /// ledgers (`validated_seq+1..lcl_seq`) are backfilled contiguously.
    pub async fn backfill_missing_ancestors(
        &mut self,
        tip: &LedgerHeader,
        now_ms: u64,
        ledger_mgr: &mut LedgerManager,
        overlay: &OverlayHandle,
    ) {
        let mut cur_seq = tip.ledger_seq;
        let mut cur_parent = Hash256(tip.parent_hash);
        let mut visited = HashSet::new();
        while cur_seq > 1 && !cur_parent.is_zero() {
            if !visited.insert(cur_parent) {
                break;
            }
            let parent_seq = cur_seq.saturating_sub(1);
            if !ledger_mgr.has_ledger(&cur_parent) {
                self.start_acquire_ledger(
                    cur_parent,
                    Some(parent_seq),
                    now_ms,
                    ledger_mgr,
                    overlay,
                )
                .await;
                break;
            }
            let Ok(Some(parent_snap)) = ledger_mgr.get_snapshot(&cur_parent) else {
                break;
            };
            if parent_snap.header.ledger_seq >= cur_seq {
                break;
            }
            cur_seq = parent_snap.header.ledger_seq;
            cur_parent = Hash256(parent_snap.header.parent_hash);
        }
    }

    /// Processes an incoming [`TMLedgerData`] response, returning any completed ledger or `TxSet`.
    pub async fn handle_ledger_data(
        &mut self,
        peer_id: PeerId,
        ldata: &TMLedgerData,
        now_ms: u64,
        ledger_mgr: &mut LedgerManager,
        overlay: &OverlayHandle,
    ) -> Result<Option<CompletedSync>, ValidatorError> {
        if let Some(err) = ldata.error {
            warn!(
                hash = %ldata.ledger_hash,
                error = ?err,
                "ledger data reply carried an error"
            );
            self.release_peer_fetch(&ldata.ledger_hash, peer_id);
            self.send_ledger_requests(ldata.ledger_hash, now_ms, overlay)
                .await;
            return Ok(None);
        }

        if ldata.info_type == TMLedgerInfoType::LiTsCandidate {
            return self
                .handle_tx_set_data(ldata, now_ms, ledger_mgr, overlay)
                .await;
        }

        let hash = ldata.ledger_hash;
        let Some(entry) = self.pending_ledgers.get_mut(&hash) else {
            warn!(
                %hash,
                info = ?ldata.info_type,
                "ledger data for a hash this node is not fetching"
            );
            return Ok(None);
        };

        match ldata.info_type {
            TMLedgerInfoType::LiBase => {
                if !matches!(entry.stage, LedgerSyncStage::AwaitingBase) {
                    return Ok(None);
                }
                let (header, state_root_wire, tx_root_wire) = match ldata.decode_base_header() {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(%hash, error = %e, "ignoring malformed LiBase response");
                        return Ok(None);
                    }
                };
                let mut state_map = SHAMap::new_syncing(SHAMapKind::State, header.account_hash);
                let mut tx_map =
                    SHAMap::new_syncing(SHAMapKind::TransactionWithMeta, header.tx_hash);

                if let Some(root_wire) = state_root_wire {
                    if let Err(e) = state_map.add_root_node_wire(root_wire) {
                        warn!(%hash, error = %e, "LiBase state root did not apply");
                    }
                }
                if let Some(root_wire) = tx_root_wire {
                    if let Err(e) = tx_map.add_root_node_wire(root_wire) {
                        warn!(%hash, error = %e, "LiBase tx root did not apply");
                    }
                }

                info!(
                    %hash,
                    seq = header.ledger_seq,
                    "pinned ledger header applied"
                );
                entry.ledger_seq = Some(header.ledger_seq);
                entry.stage = LedgerSyncStage::FetchingNodes {
                    header: Box::new(header),
                    state_map,
                    tx_map,
                };
                entry.last_request_ms = now_ms;
                entry.attempts = 0;
            }
            TMLedgerInfoType::LiAsNode => {
                if let LedgerSyncStage::FetchingNodes { state_map, .. } = &mut entry.stage {
                    if let Err(e) = ldata.apply_to_shamap(state_map) {
                        warn!(%hash, error = %e, "LiAsNode did not apply");
                    }
                    entry.last_request_ms = now_ms;
                    entry.attempts = 0;
                }
            }
            TMLedgerInfoType::LiTxNode => {
                if let LedgerSyncStage::FetchingNodes { tx_map, .. } = &mut entry.stage {
                    if let Err(e) = ldata.apply_to_shamap(tx_map) {
                        warn!(%hash, error = %e, "LiTxNode did not apply");
                    }
                    entry.last_request_ms = now_ms;
                    entry.attempts = 0;
                }
            }
            TMLedgerInfoType::LiTsCandidate => unreachable!(),
        }

        // Free this peer's slot before the next ask. Applied nodes are already
        // in the tree; anything this reply did not carry can be asked of another
        // peer immediately, instead of sitting out a timer.
        self.release_peer_fetch(&hash, peer_id);

        let is_complete = matches!(
            &self.pending_ledgers.get(&hash).map(|p| &p.stage),
            Some(LedgerSyncStage::FetchingNodes {
                state_map,
                tx_map,
                ..
            }) if state_map.is_complete() && tx_map.is_complete()
        );

        if is_complete {
            let Some(PendingLedgerSync {
                stage:
                    LedgerSyncStage::FetchingNodes {
                        header,
                        mut state_map,
                        mut tx_map,
                    },
                ..
            }) = self.pending_ledgers.remove(&hash)
            else {
                return Ok(None);
            };
            let mut header = *header;

            state_map.set_immutable();
            tx_map.set_immutable();
            if state_map.root_hash() != header.account_hash || tx_map.root_hash() != header.tx_hash
            {
                debug!(%hash, "acquired ledger SHAMap root hash mismatch");
                return Ok(None);
            }
            header.accepted = true;

            ledger_mgr.store_acquired_ledger(header.clone(), state_map, tx_map)?;

            // Backfill missing ancestors down to local chain so `ledger(seq)` & `complete_ledgers` are contiguous.
            self.backfill_missing_ancestors(&header, now_ms, ledger_mgr, overlay)
                .await;

            return Ok(Some(CompletedSync::Ledger(header)));
        }

        self.send_ledger_requests(hash, now_ms, overlay).await;
        Ok(None)
    }

    async fn handle_tx_set_data(
        &mut self,
        ldata: &TMLedgerData,
        now_ms: u64,
        ledger_mgr: &mut LedgerManager,
        overlay: &OverlayHandle,
    ) -> Result<Option<CompletedSync>, ValidatorError> {
        let hash = ldata.ledger_hash;
        let Some(entry) = self.pending_tx_sets.get_mut(&hash) else {
            return Ok(None);
        };
        let _ = ldata.apply_to_shamap(&mut entry.map);
        entry.last_request_ms = now_ms;
        entry.attempts = 0;

        if entry.map.is_complete() {
            let mut completed = self.pending_tx_sets.remove(&hash).expect("checked");
            completed.map.set_immutable();
            if completed.map.root_hash256() != hash {
                debug!(%hash, "acquired TxSet root hash mismatch");
                return Ok(None);
            }
            let tx_set = TxSet::from_shamap(completed.map)?;
            ledger_mgr.insert_tx_set(tx_set.clone());
            return Ok(Some(CompletedSync::TxSet(tx_set)));
        }

        self.send_tx_set_requests(hash, now_ms, overlay).await;
        Ok(None)
    }

    /// Re-sends requests for any stalled in-flight ledger or `TxSet` acquisitions.
    pub async fn poll_retries(&mut self, now_ms: u64, overlay: &OverlayHandle) {
        self.pending_ledgers
            .retain(|_, p| p.attempts < SYNC_MAX_ATTEMPTS);
        self.pending_tx_sets
            .retain(|_, p| p.attempts < SYNC_MAX_ATTEMPTS);

        let stalled_ledgers: Vec<Hash256> = self
            .pending_ledgers
            .iter()
            .filter_map(|(&h, p)| {
                if now_ms.saturating_sub(p.last_request_ms) >= SYNC_RETRY_INTERVAL_MS {
                    Some(h)
                } else {
                    None
                }
            })
            .collect();
        for hash in stalled_ledgers {
            self.send_ledger_requests(hash, now_ms, overlay).await;
        }

        let stalled_sets: Vec<Hash256> = self
            .pending_tx_sets
            .iter()
            .filter_map(|(&h, p)| {
                if now_ms.saturating_sub(p.last_request_ms) >= SYNC_RETRY_INTERVAL_MS {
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
        let cookie = self.alloc_cookie();
        let Some(entry) = self.pending_tx_sets.get_mut(&hash) else {
            return;
        };
        let missing = entry.map.missing_nodes(SYNC_MAX_MISSING_BATCH);
        if missing.is_empty() {
            return;
        }
        let node_ids: Vec<[u8; 33]> = missing.into_iter().map(|(id, _)| id.to_bytes()).collect();
        entry.last_request_ms = now_ms;
        let idx = (entry.attempts as usize) % peers.len();
        entry.attempts = entry.attempts.saturating_add(1);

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
        if overlay.request_ledger(peers[idx].id, req).await.is_ok() {
            self.sent_get_ledger_count = self.sent_get_ledger_count.saturating_add(1);
        }
    }

    async fn send_ledger_requests(&mut self, hash: Hash256, now_ms: u64, overlay: &OverlayHandle) {
        let peers = overlay.peers().await;
        if peers.is_empty() {
            return;
        }
        if self
            .pending_ledgers
            .get(&hash)
            .is_some_and(|entry| matches!(entry.stage, LedgerSyncStage::FetchingNodes { .. }))
        {
            self.fill_fetch_pipeline(hash, now_ms, overlay, &peers)
                .await;
            return;
        }
        let cookie_a = self.alloc_cookie();
        let cookie_b = self.alloc_cookie();

        let Some(entry) = self.pending_ledgers.get_mut(&hash) else {
            return;
        };
        entry.last_request_ms = now_ms;
        let attempt = entry.attempts as usize;
        entry.attempts = entry.attempts.saturating_add(1);

        let mut reqs = Vec::new();
        match &entry.stage {
            LedgerSyncStage::AwaitingBase => {
                reqs.push(TMGetLedger {
                    itype: TMLedgerInfoType::LiBase,
                    ltype: Some(TMLedgerType::LtClosed),
                    ledger_hash: Some(hash),
                    ledger_seq: entry.ledger_seq,
                    node_ids: Vec::new(),
                    request_cookie: Some(u64::from(cookie_a)),
                    query_type: None,
                    query_depth: None,
                });
            }
            LedgerSyncStage::FetchingNodes {
                header,
                state_map,
                tx_map,
            } => {
                let state_missing = state_map.missing_nodes(SYNC_MAX_MISSING_BATCH);
                if !state_missing.is_empty() {
                    reqs.push(TMGetLedger {
                        itype: TMLedgerInfoType::LiAsNode,
                        ltype: Some(TMLedgerType::LtClosed),
                        ledger_hash: Some(hash),
                        ledger_seq: Some(header.ledger_seq),
                        node_ids: state_missing
                            .into_iter()
                            .map(|(id, _)| id.to_bytes())
                            .collect(),
                        request_cookie: Some(u64::from(cookie_a)),
                        query_type: None,
                        query_depth: Some(3),
                    });
                }
                let tx_missing = tx_map.missing_nodes(SYNC_MAX_MISSING_BATCH);
                if !tx_missing.is_empty() {
                    reqs.push(TMGetLedger {
                        itype: TMLedgerInfoType::LiTxNode,
                        ltype: Some(TMLedgerType::LtClosed),
                        ledger_hash: Some(hash),
                        ledger_seq: Some(header.ledger_seq),
                        node_ids: tx_missing
                            .into_iter()
                            .map(|(id, _)| id.to_bytes())
                            .collect(),
                        request_cookie: Some(u64::from(cookie_b)),
                        query_type: None,
                        query_depth: Some(3),
                    });
                }
            }
        }

        if reqs.is_empty() {
            return;
        }

        // On first LiBase request or retry, target peers most likely to have the ledger
        // (and on LiBase attempt 0, send to all peers if <= 4 so WrongLedger/mock tests
        // always observe the request deterministically).
        if matches!(entry.stage, LedgerSyncStage::AwaitingBase) && attempt == 0 && peers.len() <= 4
        {
            for p in &peers {
                for r in &reqs {
                    if overlay.request_ledger(p.id, r.clone()).await.is_ok() {
                        self.sent_get_ledger_count = self.sent_get_ledger_count.saturating_add(1);
                    }
                }
            }
            return;
        }

        let target_peer = peers[attempt % peers.len()].id;
        for r in &reqs {
            if overlay.request_ledger(target_peer, r.clone()).await.is_ok() {
                self.sent_get_ledger_count = self.sent_get_ledger_count.saturating_add(1);
            }
        }
    }

    fn release_peer_fetch(&mut self, hash: &Hash256, peer_id: PeerId) {
        let Some(entry) = self.pending_ledgers.get_mut(hash) else {
            return;
        };
        // A reply means this peer's ask is done, whether or not it echoed the
        // cookie. Waiting out the stall would re-ask nodes already on the wire.
        entry.in_flight.retain(|req| req.peer != peer_id);
    }

    /// Asks every peer that has a free slot for a distinct batch of missing nodes.
    ///
    /// Protocol constraints stay: node-id count under the peer hard cap, and the
    /// tree is still accepted only when its root hash matches. The pace does not:
    /// each peer has one slot, a reply frees it immediately, and a stall of
    /// several seconds is the only re-ask.
    async fn fill_fetch_pipeline(
        &mut self,
        hash: Hash256,
        now_ms: u64,
        overlay: &OverlayHandle,
        peers: &[xrpl_overlay::PeerInfo],
    ) {
        let planned = {
            let Some(entry) = self.pending_ledgers.get_mut(&hash) else {
                return;
            };
            entry
                .in_flight
                .retain(|req| now_ms.saturating_sub(req.sent_ms) < SYNC_FETCH_STALL_MS);
            let peer_ids: Vec<PeerId> = peers.iter().map(|peer| peer.id).collect();
            let slots = free_peer_slots(&peer_ids, &entry.in_flight, SYNC_INFLIGHT_PER_PEER);
            if slots.is_empty() {
                return;
            }
            let inflight_ids: HashSet<[u8; 33]> = entry
                .in_flight
                .iter()
                .flat_map(|req| req.ids.iter().copied())
                .collect();
            let LedgerSyncStage::FetchingNodes {
                header,
                state_map,
                tx_map,
            } = &entry.stage
            else {
                return;
            };
            let seq = header.ledger_seq;
            let want = slots.len().saturating_mul(SYNC_FETCH_BATCH);
            let mut state_ids = fresh_missing(state_map, &inflight_ids, want);
            let mut tx_ids = fresh_missing(tx_map, &inflight_ids, want);
            let mut planned = Vec::new();
            for peer in slots {
                if let Some(ids) = take_batch(&mut state_ids, SYNC_FETCH_BATCH) {
                    planned.push((peer, TMLedgerInfoType::LiAsNode, seq, ids));
                } else if let Some(ids) = take_batch(&mut tx_ids, SYNC_FETCH_BATCH) {
                    planned.push((peer, TMLedgerInfoType::LiTxNode, seq, ids));
                } else {
                    break;
                }
            }
            planned
        };
        if planned.is_empty() {
            return;
        }
        debug!(
            peers = peers.len(),
            batches = planned.len(),
            nodes = planned
                .iter()
                .map(|(_, _, _, ids)| ids.len())
                .sum::<usize>(),
            "fetch pipeline filled"
        );
        for (peer, itype, seq, ids) in planned {
            let cookie = self.alloc_cookie();
            let req = TMGetLedger {
                itype,
                ltype: Some(TMLedgerType::LtClosed),
                ledger_hash: Some(hash),
                ledger_seq: Some(seq),
                node_ids: ids.clone(),
                request_cookie: Some(u64::from(cookie)),
                query_type: None,
                query_depth: Some(SYNC_FETCH_DEPTH),
            };
            if overlay.request_ledger(peer, req).await.is_ok() {
                if let Some(entry) = self.pending_ledgers.get_mut(&hash) {
                    entry.last_request_ms = now_ms;
                    entry.in_flight.push(InflightGetLedger {
                        peer,
                        ids,
                        sent_ms: now_ms,
                    });
                }
                self.sent_get_ledger_count = self.sent_get_ledger_count.saturating_add(1);
            }
        }
    }
}

/// One entry per free in-flight slot. A full peer is omitted; the others are repeated
/// up to `cap`. A single global batch would return one slot no matter how many peers.
fn free_peer_slots(peers: &[PeerId], in_flight: &[InflightGetLedger], cap: usize) -> Vec<PeerId> {
    if cap == 0 {
        return Vec::new();
    }
    let mut used: HashMap<PeerId, usize> = HashMap::new();
    for req in in_flight {
        *used.entry(req.peer).or_default() += 1;
    }
    let mut slots = Vec::new();
    for &peer in peers {
        let busy = used.get(&peer).copied().unwrap_or(0);
        for _ in busy..cap {
            slots.push(peer);
        }
    }
    slots
}

fn fresh_missing(map: &SHAMap, in_flight: &HashSet<[u8; 33]>, want: usize) -> Vec<[u8; 33]> {
    if want == 0 {
        return Vec::new();
    }
    let raw = map.missing_nodes(want + in_flight.len());
    let mut out = Vec::new();
    for (id, _) in raw {
        let bytes = id.to_bytes();
        if in_flight.contains(&bytes) {
            continue;
        }
        out.push(bytes);
        if out.len() == want {
            break;
        }
    }
    out
}

fn take_batch(ids: &mut Vec<[u8; 33]>, n: usize) -> Option<Vec<[u8; 33]>> {
    if ids.is_empty() || n == 0 {
        return None;
    }
    let n = n.min(ids.len());
    Some(ids.drain(..n).collect())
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
        sync.backfill_missing_ancestors(&s5.header, 100, &mut dst, &overlay)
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
        sync.backfill_missing_ancestors(&s5.header, 200, &mut dst, &overlay)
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
        sync.backfill_missing_ancestors(tip, 100, &mut dst, &overlay)
            .await;
        let h3 = headers[2].hash256();
        assert!(sync.pending_ledgers.contains_key(&h3));
        assert_eq!(sync.pending_ledgers.get(&h3).unwrap().ledger_seq, Some(3));

        overlay.shutdown().await;
    }

    #[test]
    fn fetch_slots_are_per_peer_not_one_global_batch() {
        let peers = [PeerId(1), PeerId(2), PeerId(3)];
        let idle = free_peer_slots(&peers, &[], SYNC_INFLIGHT_PER_PEER);
        assert_eq!(
            idle.len(),
            peers.len() * SYNC_INFLIGHT_PER_PEER,
            "a rippled-shaped single batch would leave the other peers idle"
        );

        let busy = vec![
            InflightGetLedger {
                peer: PeerId(2),
                ids: vec![[9; 33]],
                sent_ms: 0,
            },
            InflightGetLedger {
                peer: PeerId(2),
                ids: vec![[8; 33]],
                sent_ms: 0,
            },
        ];
        let slots = free_peer_slots(&peers, &busy, SYNC_INFLIGHT_PER_PEER);
        assert!(!slots.contains(&PeerId(2)));
        assert_eq!(slots.len(), 2);

        let inflight: HashSet<[u8; 33]> = busy
            .iter()
            .flat_map(|req| req.ids.iter().copied())
            .collect();
        let mut missing: Vec<[u8; 33]> = (0..20)
            .map(|i| {
                let mut id = [0u8; 33];
                id[0] = i;
                id
            })
            .filter(|id| !inflight.contains(id))
            .collect();
        let mut seen = HashSet::new();
        let mut batches = 0;
        while batches < slots.len() {
            let Some(batch) = take_batch(&mut missing, 3) else {
                break;
            };
            for id in &batch {
                assert!(!inflight.contains(id));
                assert!(seen.insert(*id), "same node asked twice");
            }
            batches += 1;
        }
        assert_eq!(batches, 2);
    }

    #[test]
    fn node_fetch_does_not_reask_on_the_header_retry_timer() {
        assert!(
            SYNC_FETCH_STALL_MS > SYNC_RETRY_INTERVAL_MS * 4,
            "expiring a node ask on the 1.2s timer re-asks work still in flight"
        );
        assert_eq!(SYNC_FETCH_DEPTH, 1, "depth 3 on a 256-id ask pegs apply");
        assert_eq!(SYNC_INFLIGHT_PER_PEER, 1);
    }
}
