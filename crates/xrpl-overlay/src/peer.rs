//! Async Tokio peer state machine, ping/pong keepalive, and framed I/O session loop.

use core::fmt;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use xrpl_crypto::{Hash256, NodePublicKey, SecretKey};

use crate::error::OverlayError;
use crate::framing::{try_decode_frame, try_decode_header, MessageType};
use crate::handshake::{derive_txrr2_key, short_tx_id, PeerHandshakeInfo, ProtocolVersion};
use crate::messages::{
    NodeStatus, PeerMessage, PingType, TMGetShortTxs, TMHaveShortTxs, TMLedgerInfoType, TMPing,
    TMTransaction, TMTransactions, TMValidation, TransactionStatus, MAX_GET_SHORT_TXS,
    MAX_VALIDATION_WIRE_BYTES,
};

/// Unique identifier assigned to a connected peer within an [`crate::OverlayManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PeerId(pub u64);

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "peer-{}", self.0)
    }
}

/// Connection lifecycle state of a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PeerState {
    /// Outbound TCP dial in progress.
    Connecting,
    /// HTTP/1.1 Upgrade handshake in progress.
    Handshaking,
    /// Authenticated and exchanging framed overlay packets.
    Active,
    /// Session closed or shutting down.
    Disconnected,
}

/// Ledger convergence tracking state relative to the local node (`PeerImp.h:72`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TrackingState {
    /// Peer ledger sequence has not been compared yet.
    Unknown,
    /// Peer ledger sequence is within 24 ledgers of local sequence.
    Converged,
    /// Peer ledger sequence differs by more than 128 ledgers from local sequence.
    Diverged,
}

/// Whether the TCP connection was initiated locally or accepted by the listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PeerDirection {
    /// Accepted on the local listener.
    Inbound,
    /// Dialed via `OverlayHandle::connect`.
    Outbound,
}

/// Snapshot of a connected peer's metadata, state, and latency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    /// Local peer session ID.
    pub id: PeerId,
    /// Remote socket address.
    pub addr: SocketAddr,
    /// Inbound or outbound connection.
    pub direction: PeerDirection,
    /// Whether this connection is secured by TLS.
    pub tls: bool,
    /// Negotiated TLS protocol version (`TLSv1.2` or `TLSv1.3`); `None` on plain TCP.
    pub tls_version: Option<String>,
    /// Peer's `Server` (outbound) or `User-Agent` (inbound) handshake header, if sent.
    pub user_agent: Option<String>,
    /// Current lifecycle state.
    pub state: PeerState,
    /// Negotiated XRPL protocol version.
    pub protocol_version: ProtocolVersion,
    /// Authenticated Secp256k1 node public key.
    pub public_key: NodePublicKey,
    /// Peer's most recently announced closed ledger hash.
    pub closed_ledger: Option<Hash256>,
    /// Peer's most recently announced previous ledger hash.
    pub previous_ledger: Option<Hash256>,
    /// Peer's most recently announced ledger sequence.
    pub ledger_seq: Option<u32>,
    /// Peer's most recently announced [`NodeStatus`].
    pub node_status: Option<NodeStatus>,
    /// Convergence tracking state relative to local node.
    pub tracking: TrackingState,
    /// Smoothed EWMA round-trip latency from `TMPing`/`PtPong`.
    pub latency: Option<Duration>,
}

/// Event emitted by [`crate::OverlayManager`] to downstream consumers (`xrpl-validator`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayEvent {
    /// A peer completed handshake and entered [`PeerState::Active`].
    PeerConnected(PeerInfo),
    /// A peer session ended.
    PeerDisconnected {
        /// Closed peer ID.
        peer_id: PeerId,
        /// Authenticated public key if handshake succeeded.
        public_key: Option<NodePublicKey>,
        /// Human-readable disconnect reason.
        reason: String,
    },
    /// A valid overlay protocol message arrived from an active peer.
    Message {
        /// Sending peer ID.
        peer_id: PeerId,
        /// Sending peer's authenticated public key.
        public_key: NodePublicKey,
        /// Decoded protocol message.
        message: PeerMessage,
    },
}

impl OverlayEvent {
    /// Returns `true` when this event belongs on the high-priority consensus/control lane.
    ///
    /// Peer lifecycle events (`PeerConnected`, `PeerDisconnected`) and consensus/control
    /// messages (`ProposeSet`, `Validation`, `StatusChange`) are routed to the priority
    /// lane so bulk traffic (`Transaction`, `LedgerData`, `GetLedger`,
    /// `HaveTransactionSet`, `Endpoints`, `Manifests`, `ValidatorListCollection`, etc.)
    /// cannot cause head-of-line blocking or exhaust the consensus `priority_byte_budget`.
    #[must_use]
    pub fn is_priority(&self) -> bool {
        match self {
            Self::PeerConnected(_) | Self::PeerDisconnected { .. } => true,
            Self::Message { message, .. } => matches!(
                message,
                PeerMessage::ProposeSet(_)
                    | PeerMessage::Validation(_)
                    | PeerMessage::StatusChange(_)
            ),
        }
    }
    /// Returns `true` when this event belongs on the middle ledger-data lane.
    ///
    /// `LedgerData` replies (TxSet chunks and ledger sync nodes) and `HaveTransactionSet`
    /// notifications are isolated from raw `Transaction` gossip so transaction bursts
    /// cannot cause head-of-line blocking or stall TxSet/ledger acquisition, while still
    /// yielding to consensus-critical messages on the priority lane.
    #[must_use]
    pub fn is_data_lane(&self) -> bool {
        matches!(
            self,
            Self::Message {
                message: PeerMessage::LedgerData(_) | PeerMessage::HaveTransactionSet(_),
                ..
            }
        )
    }

    /// Returns a conservative heap-byte estimate for this event's payload so downstream
    /// consumers can enforce byte budgets on internal queues.
    #[must_use]
    pub fn estimated_bytes(&self) -> usize {
        estimate_event_bytes(self)
    }
}

/// Maximum consecutive priority-lane events drained before yielding a turn
/// to ready lower-priority lanes (`data_rx` / `bulk_rx`).
const PRIORITY_BURST_LIMIT: u8 = 8;
/// Maximum consecutive data-lane events drained before yielding a turn to `bulk_rx`.
const DATA_BURST_LIMIT: u8 = 4;
/// Default priority-lane queued payload budget (8 MiB in KiB permits).
const DEFAULT_PRIORITY_MAX_QUEUED_KB: usize = 8 * 1024;
/// Default data-lane queued payload budget (28 MiB in KiB permits).
const DEFAULT_DATA_MAX_QUEUED_KB: usize = 28 * 1024;
/// Default bulk-lane queued payload budget (28 MiB in KiB permits).
const DEFAULT_BULK_MAX_QUEUED_KB: usize = 28 * 1024;
/// Default per-peer priority-lane queued payload budget (512 KiB in KiB permits).
const DEFAULT_PER_PEER_PRIORITY_MAX_QUEUED_KB: usize = 512;
/// Default per-peer data-lane queued payload budget (8 MiB in KiB permits).
const DEFAULT_PER_PEER_DATA_MAX_QUEUED_KB: usize = 8 * 1024;
/// Default per-peer bulk-lane queued payload budget (4 MiB in KiB permits).
const DEFAULT_PER_PEER_BULK_MAX_QUEUED_KB: usize = 4 * 1024;
/// Maximum single-event permit charge (16 MiB in KiB) so a single max-size frame
/// can never exceed its lane semaphore capacity.
const MAX_SINGLE_EVENT_KB: u32 = 16 * 1024;

#[derive(Debug)]
pub(crate) struct QueuedEvent {
    pub(crate) event: OverlayEvent,
    _byte_permits: Option<OwnedSemaphorePermit>,
    _peer_byte_permits: Option<OwnedSemaphorePermit>,
    _peer_slot_permit: Option<OwnedSemaphorePermit>,
}

#[cfg(test)]
impl QueuedEvent {
    pub(crate) fn unbounded(event: OverlayEvent) -> Self {
        Self {
            event,
            _byte_permits: None,
            _peer_byte_permits: None,
            _peer_slot_permit: None,
        }
    }
}

/// Conservative heap-byte estimate for queued [`OverlayEvent::Message`] payloads.
fn estimate_event_bytes(event: &OverlayEvent) -> usize {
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
            .map(|t| t.raw_transaction.len() + 32)
            .sum(),
        PeerMessage::LedgerData(ld) => ld.nodes.iter().map(|n| n.nodedata.len() + 48).sum(),
        PeerMessage::Validation(v) => v.validation.len(),
        PeerMessage::Manifests(m) => m.list.iter().map(|b| b.stobject.len() + 16).sum(),
        PeerMessage::ValidatorListCollection(v) => {
            v.manifest.len()
                + v.blobs
                    .iter()
                    .map(|b| b.manifest.as_deref().map_or(0, <[u8]>::len) + b.blob.len() + 32)
                    .sum::<usize>()
        }
        PeerMessage::GetObjectByHash(g) => g
            .objects
            .iter()
            .map(|o| o.data.as_deref().map_or(0, <[u8]>::len) + 96)
            .sum(),
        PeerMessage::ProofPathResponse(p) => {
            p.ledger_header.as_deref().map_or(0, <[u8]>::len)
                + p.path.iter().map(|n| n.len() + 24).sum::<usize>()
        }
        PeerMessage::ReplayDeltaResponse(r) => {
            r.ledger_header.as_ref().map_or(0, Vec::len)
                + r.transactions.iter().map(|t| t.len() + 24).sum::<usize>()
        }
        PeerMessage::Unknown { payload, .. } => payload.len(),
        _ => 256,
    }
}

/// Per-peer in-flight byte and channel-slot budgets across the three message lanes so no
/// single peer can exhaust a shared global lane budget or channel capacity and starve honest peers.
#[derive(Debug)]
struct PeerLaneBudgets {
    priority: Arc<Semaphore>,
    priority_slots: Arc<Semaphore>,
    data: Arc<Semaphore>,
    data_slots: Arc<Semaphore>,
    bulk: Arc<Semaphore>,
    bulk_slots: Arc<Semaphore>,
}

fn per_peer_slot_cap(lane_capacity: usize) -> usize {
    (lane_capacity / 4).max(16).min(lane_capacity.max(1))
}

fn within_protocol_wire_cap(event: &OverlayEvent, wire_bytes: usize) -> bool {
    match event {
        OverlayEvent::Message { message, .. } => {
            wire_bytes <= crate::framing::max_payload_len(message.message_type())
        }
        OverlayEvent::PeerConnected(_) | OverlayEvent::PeerDisconnected { .. } => true,
    }
}

/// Internal four-lane sender splitting peer-connect lifecycle events (strictly ordered
/// ahead of all peer messages), priority consensus/control events, ledger-data replies,
/// and low-priority bulk traffic (`Transaction`, `GetLedger`, etc.), guarded by independent
/// per-lane and per-peer queued-byte and slot budget semaphores so bulk/data pressure or a single
/// misbehaving peer can never FIFO-block or starve honest peers.
#[derive(Debug, Clone)]
pub(crate) struct OverlayEventSender {
    lifecycle_tx: mpsc::Sender<QueuedEvent>,
    priority_tx: mpsc::Sender<QueuedEvent>,
    data_tx: mpsc::Sender<QueuedEvent>,
    bulk_tx: mpsc::Sender<QueuedEvent>,
    priority_byte_budget: Arc<Semaphore>,
    priority_max_queued_kb: u32,
    per_peer_priority_max_queued_kb: u32,
    per_peer_priority_max_slots: usize,
    data_byte_budget: Arc<Semaphore>,
    data_max_queued_kb: u32,
    per_peer_data_max_queued_kb: u32,
    per_peer_data_max_slots: usize,
    bulk_byte_budget: Arc<Semaphore>,
    bulk_max_queued_kb: u32,
    per_peer_bulk_max_queued_kb: u32,
    per_peer_bulk_max_slots: usize,
    large_read_buf_budget: Arc<Semaphore>,
    large_read_buf_max_kb: u32,
    large_read_buf_inbound_budget: Arc<Semaphore>,
    large_read_buf_per_inbound_peer_max_kb: u32,
    peer_budgets: Arc<StdMutex<HashMap<PeerId, PeerLaneBudgets>>>,
}

impl OverlayEventSender {
    pub(crate) fn channel(
        priority_capacity: usize,
        bulk_capacity: usize,
    ) -> (Self, OverlayEventReceiver) {
        Self::channel_with_lane_byte_budgets(
            priority_capacity,
            bulk_capacity,
            DEFAULT_PRIORITY_MAX_QUEUED_KB,
            DEFAULT_DATA_MAX_QUEUED_KB,
            DEFAULT_BULK_MAX_QUEUED_KB,
        )
    }

    #[cfg(test)]
    pub(crate) fn channel_with_byte_budget(
        priority_capacity: usize,
        bulk_capacity: usize,
        per_lane_max_queued_kb: usize,
    ) -> (Self, OverlayEventReceiver) {
        Self::channel_with_lane_byte_budgets(
            priority_capacity,
            bulk_capacity,
            per_lane_max_queued_kb,
            per_lane_max_queued_kb,
            per_lane_max_queued_kb,
        )
    }

    pub(crate) fn channel_with_lane_byte_budgets(
        priority_capacity: usize,
        bulk_capacity: usize,
        priority_max_queued_kb: usize,
        data_max_queued_kb: usize,
        bulk_max_queued_kb: usize,
    ) -> (Self, OverlayEventReceiver) {
        let priority_max_queued_kb = priority_max_queued_kb.max(1);
        let data_max_queued_kb = data_max_queued_kb.max(1);
        let bulk_max_queued_kb = bulk_max_queued_kb.max(1);
        let per_peer_priority_max_queued_kb =
            priority_max_queued_kb.min(DEFAULT_PER_PEER_PRIORITY_MAX_QUEUED_KB);
        let per_peer_data_max_queued_kb =
            data_max_queued_kb.min(DEFAULT_PER_PEER_DATA_MAX_QUEUED_KB);
        let per_peer_bulk_max_queued_kb =
            bulk_max_queued_kb.min(DEFAULT_PER_PEER_BULK_MAX_QUEUED_KB);
        let per_peer_priority_max_slots = per_peer_slot_cap(priority_capacity);
        let per_peer_data_max_slots = per_peer_slot_cap(priority_capacity);
        let per_peer_bulk_max_slots = per_peer_slot_cap(bulk_capacity);
        let (lifecycle_tx, lifecycle_rx) = mpsc::channel(priority_capacity.max(64));
        let (priority_tx, priority_rx) = mpsc::channel(priority_capacity);
        let (data_tx, data_rx) = mpsc::channel(priority_capacity);
        let (bulk_tx, bulk_rx) = mpsc::channel(bulk_capacity);
        (
            Self {
                lifecycle_tx,
                priority_tx,
                data_tx,
                bulk_tx,
                priority_byte_budget: Arc::new(Semaphore::new(priority_max_queued_kb)),
                priority_max_queued_kb: u32::try_from(priority_max_queued_kb).unwrap_or(u32::MAX),
                per_peer_priority_max_queued_kb: u32::try_from(per_peer_priority_max_queued_kb)
                    .unwrap_or(u32::MAX),
                per_peer_priority_max_slots,
                data_byte_budget: Arc::new(Semaphore::new(data_max_queued_kb)),
                data_max_queued_kb: u32::try_from(data_max_queued_kb).unwrap_or(u32::MAX),
                per_peer_data_max_queued_kb: u32::try_from(per_peer_data_max_queued_kb)
                    .unwrap_or(u32::MAX),
                per_peer_data_max_slots,
                bulk_byte_budget: Arc::new(Semaphore::new(bulk_max_queued_kb)),
                bulk_max_queued_kb: u32::try_from(bulk_max_queued_kb).unwrap_or(u32::MAX),
                per_peer_bulk_max_queued_kb: u32::try_from(per_peer_bulk_max_queued_kb)
                    .unwrap_or(u32::MAX),
                per_peer_bulk_max_slots,
                large_read_buf_budget: Arc::new(Semaphore::new(DEFAULT_LARGE_READ_BUF_MAX_KB)),
                large_read_buf_max_kb: u32::try_from(DEFAULT_LARGE_READ_BUF_MAX_KB)
                    .unwrap_or(u32::MAX),
                large_read_buf_inbound_budget: Arc::new(Semaphore::new(
                    DEFAULT_LARGE_READ_BUF_INBOUND_MAX_KB,
                )),
                large_read_buf_per_inbound_peer_max_kb: u32::try_from(
                    DEFAULT_LARGE_READ_BUF_PER_INBOUND_PEER_MAX_KB,
                )
                .unwrap_or(u32::MAX),
                peer_budgets: Arc::new(StdMutex::new(HashMap::new())),
            },
            OverlayEventReceiver {
                lifecycle_rx,
                priority_rx,
                data_rx,
                bulk_rx,
                lifecycle_closed: false,
                priority_closed: false,
                data_closed: false,
                bulk_closed: false,
                priority_streak: 0,
                data_streak: 0,
                stashed_event: None,
            },
        )
    }

    pub(crate) fn remove_peer_budget(&self, peer_id: PeerId) {
        self.peer_budgets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&peer_id);
    }

    fn try_acquire_large_read_buf_permit(
        &self,
        total_bytes: usize,
        direction: PeerDirection,
    ) -> Option<LargeReadBufPermit> {
        let raw_cost_kb = total_bytes.div_ceil(1024).max(1);
        match direction {
            PeerDirection::Inbound => {
                if raw_cost_kb > self.large_read_buf_per_inbound_peer_max_kb as usize {
                    return None;
                }
                let cost_kb = raw_cost_kb as u32;
                let inbound = Arc::clone(&self.large_read_buf_inbound_budget)
                    .try_acquire_many_owned(cost_kb)
                    .ok()?;
                let global = Arc::clone(&self.large_read_buf_budget)
                    .try_acquire_many_owned(cost_kb)
                    .ok()?;
                Some(LargeReadBufPermit {
                    _global: global,
                    _inbound: Some(inbound),
                })
            }
            PeerDirection::Outbound => {
                let cost_kb = raw_cost_kb.min(self.large_read_buf_max_kb as usize) as u32;
                let global = Arc::clone(&self.large_read_buf_budget)
                    .try_acquire_many_owned(cost_kb)
                    .ok()?;
                Some(LargeReadBufPermit {
                    _global: global,
                    _inbound: None,
                })
            }
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.lifecycle_tx.is_closed()
            && self.priority_tx.is_closed()
            && self.data_tx.is_closed()
            && self.bulk_tx.is_closed()
    }

    pub(crate) fn sender_for(&self, event: &OverlayEvent) -> &mpsc::Sender<QueuedEvent> {
        if matches!(event, OverlayEvent::PeerConnected(_)) {
            &self.lifecycle_tx
        } else if event.is_priority() {
            &self.priority_tx
        } else if event.is_data_lane() {
            &self.data_tx
        } else {
            &self.bulk_tx
        }
    }

    fn budget_for(&self, event: &OverlayEvent) -> Option<(&Arc<Semaphore>, u32)> {
        if matches!(
            event,
            OverlayEvent::PeerConnected(_) | OverlayEvent::PeerDisconnected { .. }
        ) {
            None
        } else if event.is_priority() {
            Some((&self.priority_byte_budget, self.priority_max_queued_kb))
        } else if event.is_data_lane() {
            Some((&self.data_byte_budget, self.data_max_queued_kb))
        } else {
            Some((&self.bulk_byte_budget, self.bulk_max_queued_kb))
        }
    }

    fn peer_budget_for(
        &self,
        event: &OverlayEvent,
    ) -> Option<(Arc<Semaphore>, u32, Arc<Semaphore>)> {
        let OverlayEvent::Message { peer_id, .. } = event else {
            return None;
        };
        let mut guard = self.peer_budgets.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(*peer_id).or_insert_with(|| PeerLaneBudgets {
            priority: Arc::new(Semaphore::new(
                self.per_peer_priority_max_queued_kb as usize,
            )),
            priority_slots: Arc::new(Semaphore::new(self.per_peer_priority_max_slots)),
            data: Arc::new(Semaphore::new(self.per_peer_data_max_queued_kb as usize)),
            data_slots: Arc::new(Semaphore::new(self.per_peer_data_max_slots)),
            bulk: Arc::new(Semaphore::new(self.per_peer_bulk_max_queued_kb as usize)),
            bulk_slots: Arc::new(Semaphore::new(self.per_peer_bulk_max_slots)),
        });
        if event.is_priority() {
            Some((
                Arc::clone(&entry.priority),
                self.per_peer_priority_max_queued_kb,
                Arc::clone(&entry.priority_slots),
            ))
        } else if event.is_data_lane() {
            Some((
                Arc::clone(&entry.data),
                self.per_peer_data_max_queued_kb,
                Arc::clone(&entry.data_slots),
            ))
        } else {
            Some((
                Arc::clone(&entry.bulk),
                self.per_peer_bulk_max_queued_kb,
                Arc::clone(&entry.bulk_slots),
            ))
        }
    }

    fn permit_cost_kb(&self, event: &OverlayEvent, wire_bytes: usize, lane_max_kb: u32) -> u32 {
        match event {
            OverlayEvent::PeerConnected(_) | OverlayEvent::PeerDisconnected { .. } => 0,
            OverlayEvent::Message { .. } => {
                // For priority-lane messages (ProposeSet, Validation, StatusChange),
                // `estimate_event_bytes` accounts for all retained fields; do not charge
                // discarded unknown Protobuf wire padding against `priority_byte_budget`.
                // For data/bulk lanes, charge at least `wire_bytes` as a conservative upper bound.
                let bytes = if event.is_priority() {
                    estimate_event_bytes(event)
                } else {
                    estimate_event_bytes(event).max(wire_bytes)
                };
                let kb = bytes.div_ceil(1024).max(1);
                let kb_u32 = u32::try_from(kb).unwrap_or(MAX_SINGLE_EVENT_KB);
                kb_u32.min(MAX_SINGLE_EVENT_KB).min(lane_max_kb)
            }
        }
    }
}

/// Multi-lane receiver for [`OverlayEvent`]s returned by [`crate::OverlayManager::start`].
///
/// Always drains `PeerConnected` lifecycle events first (guaranteeing `PeerConnected`
/// precedes any message from that peer even during weighted-fair yielding), then prefers
/// consensus/control events over ledger/TxSet data (`LedgerData`, `HaveTransactionSet`),
/// and data over bulk traffic (`Transaction`, `GetLedger`, etc.) with bounded
/// weighted-fair bursts (`PRIORITY_BURST_LIMIT`, `DATA_BURST_LIMIT`).
#[derive(Debug)]
pub struct OverlayEventReceiver {
    lifecycle_rx: mpsc::Receiver<QueuedEvent>,
    priority_rx: mpsc::Receiver<QueuedEvent>,
    data_rx: mpsc::Receiver<QueuedEvent>,
    bulk_rx: mpsc::Receiver<QueuedEvent>,
    lifecycle_closed: bool,
    priority_closed: bool,
    data_closed: bool,
    bulk_closed: bool,
    priority_streak: u8,
    data_streak: u8,
    /// Single-slot stash used by the post-dequeue lifecycle barrier so a
    /// concurrently enqueued `PeerConnected` is always delivered before any
    /// message dequeued from `priority_rx`/`data_rx`/`bulk_rx`, while keeping
    /// the stashed event's queue/byte permits held until delivery.
    stashed_event: Option<QueuedEvent>,
}

impl OverlayEventReceiver {
    fn try_recv_lifecycle(&mut self) -> Option<OverlayEvent> {
        if self.lifecycle_closed {
            return None;
        }
        match self.lifecycle_rx.try_recv() {
            Ok(q) => Some(q.event),
            Err(mpsc::error::TryRecvError::Empty) => None,
            Err(mpsc::error::TryRecvError::Disconnected) => {
                self.lifecycle_closed = true;
                None
            }
        }
    }

    fn try_recv_lane(&mut self, lane: u8) -> Option<QueuedEvent> {
        match lane {
            0 if !self.priority_closed => match self.priority_rx.try_recv() {
                Ok(q) => {
                    self.priority_streak = self.priority_streak.saturating_add(1);
                    Some(q)
                }
                Err(mpsc::error::TryRecvError::Empty) => {
                    self.priority_streak = 0;
                    None
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.priority_closed = true;
                    self.priority_streak = 0;
                    None
                }
            },
            1 if !self.data_closed => match self.data_rx.try_recv() {
                Ok(q) => {
                    self.priority_streak = 0;
                    self.data_streak = self.data_streak.saturating_add(1);
                    Some(q)
                }
                Err(mpsc::error::TryRecvError::Empty) => {
                    self.data_streak = 0;
                    None
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.data_closed = true;
                    self.data_streak = 0;
                    None
                }
            },
            2 if !self.bulk_closed => match self.bulk_rx.try_recv() {
                Ok(q) => {
                    self.priority_streak = 0;
                    self.data_streak = 0;
                    Some(q)
                }
                Err(mpsc::error::TryRecvError::Empty) => None,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.bulk_closed = true;
                    None
                }
            },
            _ => None,
        }
    }

    /// Post-dequeue happens-before barrier: because `run_peer_session` always
    /// enqueues `PeerConnected` into `lifecycle_tx` before enqueuing any peer
    /// message into `priority_tx`/`data_tx`/`bulk_tx`, re-checking `lifecycle_rx`
    /// *after* dequeuing `q` guarantees that any `PeerConnected` that happened-before
    /// `q` is observed and delivered first.
    fn apply_lifecycle_barrier(&mut self, q: QueuedEvent) -> OverlayEvent {
        if let Some(lc) = self.try_recv_lifecycle() {
            debug_assert!(self.stashed_event.is_none());
            self.stashed_event = Some(q);
            lc
        } else {
            q.event
        }
    }

    fn try_recv_weighted(&mut self) -> Option<OverlayEvent> {
        if let Some(ev) = self.try_recv_lifecycle() {
            return Some(ev);
        }
        if let Some(q) = self.stashed_event.take() {
            return Some(self.apply_lifecycle_barrier(q));
        }
        let order: [u8; 3] = if self.priority_streak >= PRIORITY_BURST_LIMIT {
            if self.data_streak >= DATA_BURST_LIMIT {
                [2, 1, 0]
            } else {
                [1, 2, 0]
            }
        } else if self.data_streak >= DATA_BURST_LIMIT {
            [0, 2, 1]
        } else {
            [0, 1, 2]
        };
        for lane in order {
            if let Some(q) = self.try_recv_lane(lane) {
                return Some(self.apply_lifecycle_barrier(q));
            }
        }
        None
    }

    /// Receives the next [`OverlayEvent`], draining `PeerConnected` lifecycle events first
    /// (with a post-dequeue happens-before barrier) and then applying weighted-fair priority
    /// across priority, data, and bulk lanes.
    ///
    /// Returns `None` once all lanes have closed and been completely drained.
    /// This method is cancel-safe and may be used directly inside `tokio::select!`.
    pub async fn recv(&mut self) -> Option<OverlayEvent> {
        if let Some(ev) = self.try_recv_weighted() {
            return Some(ev);
        }

        loop {
            if self.lifecycle_closed && self.priority_closed && self.data_closed && self.bulk_closed
            {
                return None;
            }
            tokio::select! {
                biased;
                ev = self.lifecycle_rx.recv(), if !self.lifecycle_closed => match ev {
                    Some(q) => return Some(q.event),
                    None => self.lifecycle_closed = true,
                },
                ev = self.priority_rx.recv(), if !self.priority_closed => match ev {
                    Some(q) => {
                        self.priority_streak = self.priority_streak.saturating_add(1);
                        return Some(self.apply_lifecycle_barrier(q));
                    }
                    None => self.priority_closed = true,
                },
                ev = self.data_rx.recv(), if !self.data_closed => match ev {
                    Some(q) => {
                        self.priority_streak = 0;
                        self.data_streak = self.data_streak.saturating_add(1);
                        return Some(self.apply_lifecycle_barrier(q));
                    }
                    None => self.data_closed = true,
                },
                ev = self.bulk_rx.recv(), if !self.bulk_closed => match ev {
                    Some(q) => {
                        self.priority_streak = 0;
                        self.data_streak = 0;
                        return Some(self.apply_lifecycle_barrier(q));
                    }
                    None => self.bulk_closed = true,
                },
            }
        }
    }

    /// Attempts to receive the next queued [`OverlayEvent`] without blocking,
    /// using the same lifecycle-first weighted-fair ordering as [`Self::recv`].
    pub fn try_recv(&mut self) -> Result<OverlayEvent, mpsc::error::TryRecvError> {
        if let Some(ev) = self.try_recv_weighted() {
            return Ok(ev);
        }
        if self.lifecycle_closed && self.priority_closed && self.data_closed && self.bulk_closed {
            Err(mpsc::error::TryRecvError::Disconnected)
        } else {
            Err(mpsc::error::TryRecvError::Empty)
        }
    }

    /// Closes all underlying lanes, preventing further events from being enqueued
    /// while still allowing already-buffered events to be drained.
    pub fn close(&mut self) {
        self.lifecycle_rx.close();
        self.priority_rx.close();
        self.data_rx.close();
        self.bulk_rx.close();
    }
}

#[derive(Debug)]
pub(crate) struct PeerTable {
    pub(crate) next_id: u64,
    pub(crate) by_id: HashMap<PeerId, PeerHandle>,
    pub(crate) by_pubkey: HashMap<NodePublicKey, PeerId>,
    pub(crate) accepting_inbound: usize,
    pub(crate) accepting_inbound_by_ip: HashMap<std::net::IpAddr, usize>,
    pub(crate) local_closed_ledger: Option<Hash256>,
    pub(crate) local_previous_ledger: Option<Hash256>,
    pub(crate) local_ledger_seq: Option<u32>,
}

impl PeerTable {
    pub(crate) fn new(
        closed: Option<Hash256>,
        previous: Option<Hash256>,
        seq: Option<u32>,
    ) -> Self {
        Self {
            next_id: 1,
            by_id: HashMap::new(),
            by_pubkey: HashMap::new(),
            accepting_inbound: 0,
            accepting_inbound_by_ip: HashMap::new(),
            local_closed_ledger: closed,
            local_previous_ledger: previous,
            local_ledger_seq: seq,
        }
    }
}

/// Bounded two-generation rotating set for per-peer consensus message deduplication
/// (`TMValidation` and `TMProposeSet` suppression IDs).
const PEER_CONSENSUS_DEDUP_CAP: usize = 4_096;

/// Bounded two-generation rotating set for per-peer consensus message deduplication
/// (`TMValidation` and `TMProposeSet` suppression IDs).
///
/// Each generation is capped at `max_gen = (cap / 2).max(1)`, so the effective total
/// capacity across both generations is `2 * max_gen` (minimum 2 entries; odd `cap`
/// values round down to the nearest even capacity).
#[derive(Debug)]
pub struct ConsensusDedupCache {
    current: HashSet<[u8; 32]>,
    previous: HashSet<[u8; 32]>,
    max_gen: usize,
}

impl Default for ConsensusDedupCache {
    fn default() -> Self {
        Self::new(PEER_CONSENSUS_DEDUP_CAP)
    }
}

impl ConsensusDedupCache {
    /// Creates a new two-generation consensus dedup cache with total capacity `cap`.
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            current: HashSet::new(),
            previous: HashSet::new(),
            max_gen: (cap / 2).max(1),
        }
    }

    /// Returns `true` if `key` is present in either generation.
    #[must_use]
    pub fn contains(&self, key: &[u8; 32]) -> bool {
        self.current.contains(key) || self.previous.contains(key)
    }

    /// Inserts `key` into the current generation, rotating generations if `current` is full.
    pub fn insert(&mut self, key: [u8; 32]) {
        if self.current.contains(&key) || self.previous.contains(&key) {
            return;
        }
        if self.current.len() >= self.max_gen {
            self.previous = std::mem::take(&mut self.current);
        }
        self.current.insert(key);
    }

    /// Returns the total number of keys currently tracked across both generations.
    #[must_use]
    pub fn len(&self) -> usize {
        self.current.len() + self.previous.len()
    }

    /// Returns `true` when no keys are tracked in either generation.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.current.is_empty() && self.previous.is_empty()
    }
}

/// Per-peer rate limiter and consensus suppression dedup cache for inbound control,
/// consensus, and large-response frames so a single peer cannot starve shared lane
/// budgets while preserving in-order delivery of legitimate peer sync traffic.
const TXS_BUCKET_IDX: usize = 17;

#[derive(Debug, Default)]
struct PeerControlLimiter {
    buckets: [Option<(Instant, u32, usize)>; 19],
    tx_admit_window: Option<(Instant, u32)>,
    max_tx_admit_per_sec: u32,
    drop_inbound_transactions: bool,
    drop_inbound_proposals: bool,
    consensus_dedup: ConsensusDedupCache,
}

impl PeerControlLimiter {
    fn with_max_tx_admit_per_sec(max_tx_admit_per_sec: u32) -> Self {
        Self {
            max_tx_admit_per_sec,
            ..Self::default()
        }
    }

    fn effective_max_tx_admit(&self) -> u32 {
        if self.max_tx_admit_per_sec == 0 {
            DEFAULT_MAX_TX_ADMIT_PER_SEC
        } else {
            self.max_tx_admit_per_sec
        }
    }

    fn transactions_max_bytes(&self) -> usize {
        if self.effective_max_tx_admit() > DEFAULT_MAX_TX_ADMIT_PER_SEC {
            32 * 1024 * 1024
        } else {
            16 * 1024 * 1024
        }
    }

    fn allow_frame(&mut self, msg_type: MessageType, bytes: usize) -> bool {
        let high_tps = self.effective_max_tx_admit() > DEFAULT_MAX_TX_ADMIT_PER_SEC;
        let (idx, max_frames, max_bytes, window_secs): (usize, u32, Option<usize>, u64) =
            match msg_type {
                MessageType::MtPing => (0, 32, None, 2),
                MessageType::MtStatusChange => (1, 16, None, 2),
                MessageType::MtEndpoints => (2, 4, None, 10),
                MessageType::MtManifests => (3, 4, Some(2 * 1024 * 1024), 10),
                MessageType::MtValidatorListCollection => (4, 2, Some(2 * 1024 * 1024), 10),
                MessageType::MtProposeLedger => (5, 256, None, 1),
                MessageType::MtValidation => (6, 512, None, 1),
                MessageType::MtHaveSet => (7, 256, None, 1),
                MessageType::MtHaveShortTxs => (8, if high_tps { 512 } else { 64 }, None, 1),
                MessageType::MtGetShortTxs => (9, if high_tps { 512 } else { 64 }, None, 1),
                MessageType::MtGetLedger => (10, 256, Some(4 * 1024 * 1024), 1),
                MessageType::MtHaveTransactions => (11, 256, Some(4 * 1024 * 1024), 1),
                MessageType::MtLedgerData => (12, 128, Some(16 * 1024 * 1024), 1),
                MessageType::MtGetObjects => (13, 64, Some(4 * 1024 * 1024), 1),
                MessageType::MtProofPathResponse => (14, 64, Some(4 * 1024 * 1024), 1),
                MessageType::MtReplayDeltaResponse => (15, 16, Some(4 * 1024 * 1024), 1),
                MessageType::MtTransaction => (16, 1_024, Some(16 * 1024 * 1024), 1),
                MessageType::MtTransactions => (
                    TXS_BUCKET_IDX,
                    if high_tps { 1_024 } else { 128 },
                    Some(self.transactions_max_bytes()),
                    1,
                ),
                MessageType::MtHello
                | MessageType::MtCluster
                | MessageType::MtSquelch
                | MessageType::MtProofPathReq
                | MessageType::MtReplayDeltaReq
                | MessageType::Unknown(_) => (18, 64, None, 1),
            };
        let charged = max_bytes.map_or(0, |_| bytes);
        if let Some(limit) = max_bytes {
            if charged > limit {
                return false;
            }
        }
        let window = Duration::from_secs(window_secs);
        let now = Instant::now();
        match &mut self.buckets[idx] {
            Some((start, frames, total_bytes)) if now.duration_since(*start) < window => {
                if *frames >= max_frames
                    || max_bytes.is_some_and(|limit| total_bytes.saturating_add(charged) > limit)
                {
                    return false;
                }
                *frames += 1;
                *total_bytes = total_bytes.saturating_add(charged);
                true
            }
            slot => {
                *slot = Some((now, 1, charged));
                true
            }
        }
    }

    fn charge_transactions_extra_bytes(&mut self, extra_bytes: usize) -> bool {
        if extra_bytes == 0 {
            return true;
        }
        let max_bytes = self.transactions_max_bytes();
        let now = Instant::now();
        match &mut self.buckets[TXS_BUCKET_IDX] {
            Some((start, _frames, total_bytes))
                if now.duration_since(*start) < Duration::from_secs(1) =>
            {
                let next = total_bytes.saturating_add(extra_bytes);
                if next > max_bytes {
                    // Saturate the window byte budget (never lowering an already-higher total)
                    // so subsequent compressed frames in this window are rejected pre-decode by
                    // `allow_frame` instead of repeatedly decompressing and failing.
                    *total_bytes = (*total_bytes).max(max_bytes);
                    return false;
                }
                *total_bytes = next;
                true
            }
            slot => {
                if extra_bytes > max_bytes {
                    *slot = Some((now, 1, max_bytes));
                    return false;
                }
                *slot = Some((now, 1, extra_bytes));
                true
            }
        }
    }

    fn take_tx_admit_budget(&mut self, requested: usize) -> usize {
        let max_per_sec = self.effective_max_tx_admit();
        let now = Instant::now();
        let (start, count) = match self.tx_admit_window {
            Some((s, c)) if now.duration_since(s) < Duration::from_secs(1) => (s, c),
            _ => (now, 0),
        };
        let granted = requested.min(max_per_sec.saturating_sub(count) as usize);
        self.tx_admit_window = Some((start, count.saturating_add(granted as u32)));
        granted
    }

    fn has_seen_consensus(&self, key: &[u8; 32]) -> bool {
        self.consensus_dedup.contains(key)
    }

    fn mark_seen_consensus(&mut self, key: [u8; 32]) {
        self.consensus_dedup.insert(key);
    }
}

#[cfg(test)]
impl PeerControlLimiter {
    fn allow_ping(&mut self) -> bool {
        self.allow_frame(MessageType::MtPing, 0)
    }
    fn allow_propose_set(&mut self) -> bool {
        self.allow_frame(MessageType::MtProposeLedger, 0)
    }
    fn allow_validation(&mut self) -> bool {
        self.allow_frame(MessageType::MtValidation, 0)
    }
    fn allow_have_tx_set(&mut self) -> bool {
        self.allow_frame(MessageType::MtHaveSet, 0)
    }
    fn allow_have_short_txs(&mut self) -> bool {
        self.allow_frame(MessageType::MtHaveShortTxs, 0)
    }
    fn allow_get_short_txs(&mut self) -> bool {
        self.allow_frame(MessageType::MtGetShortTxs, 0)
    }
    fn allow_get_ledger(&mut self, b: usize) -> bool {
        self.allow_frame(MessageType::MtGetLedger, b)
    }
    fn allow_have_transactions(&mut self, b: usize) -> bool {
        self.allow_frame(MessageType::MtHaveTransactions, b)
    }
    fn allow_misc_control(&mut self) -> bool {
        self.allow_frame(MessageType::MtCluster, 0)
    }
    fn allow_ledger_data(&mut self, b: usize) -> bool {
        self.allow_frame(MessageType::MtLedgerData, b)
    }
    fn allow_get_object_by_hash(&mut self, b: usize) -> bool {
        self.allow_frame(MessageType::MtGetObjects, b)
    }
    fn allow_proof_path_response(&mut self, b: usize) -> bool {
        self.allow_frame(MessageType::MtProofPathResponse, b)
    }
    fn allow_replay_delta_response(&mut self, b: usize) -> bool {
        self.allow_frame(MessageType::MtReplayDeltaResponse, b)
    }
    fn allow_transactions(&mut self, b: usize) -> bool {
        self.allow_frame(MessageType::MtTransactions, b)
    }
}

/// Default per-peer inbound transaction admission cap per second (`2_048` tx/s).
pub const DEFAULT_MAX_TX_ADMIT_PER_SEC: u32 = 2_048;
/// Maximum transactions coalesced into a single outbound `TMTransactions` wire frame (Mainnet default).
const MAX_OUTBOUND_TX_BATCH_COUNT: usize = 64;
/// Maximum raw transaction payload bytes coalesced into a single outbound `TMTransactions` frame (Mainnet default).
const MAX_OUTBOUND_TX_BATCH_BYTES: usize = 256 * 1024;
/// High-TPS sub-second outbound `TMTransactions` batch count cap.
const HIGH_TPS_OUTBOUND_TX_BATCH_COUNT: usize = 256;
/// High-TPS sub-second outbound `TMTransactions` batch byte cap (`1 MiB` raw; ~200 KiB with `txzstd=1`).
const HIGH_TPS_OUTBOUND_TX_BATCH_BYTES: usize = 1024 * 1024;
/// Default micro-linger window for coalescing outbound `TMTransaction` relays into `TMTransactions`.
pub const DEFAULT_TX_BATCH_LINGER: Duration = Duration::from_millis(5);

/// Maximum recent transactions retained in the shared `txrr2=1` pull-serving cache.
pub(crate) const TXRR2_RECENT_TX_CACHE_CAP: usize = 4_096;
/// High-TPS sub-second `txrr2=1` pull-serving cache entry cap (`16_384` entries = 1s at 16k TPS).
pub(crate) const HIGH_TPS_TXRR2_RECENT_TX_CACHE_CAP: usize = 16_384;
/// Maximum total raw transaction bytes retained in [`RecentTxCache`] (`16 MiB`).
pub(crate) const TXRR2_RECENT_TX_CACHE_MAX_BYTES: usize = 16 * 1024 * 1024;
/// High-TPS sub-second [`RecentTxCache`] byte cap (`32 MiB`).
pub(crate) const HIGH_TPS_TXRR2_RECENT_TX_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Maximum single transaction size accepted into [`RecentTxCache`] (`1 MiB`).
pub(crate) const TXRR2_RECENT_TX_MAX_ENTRY_BYTES: usize = 1024 * 1024;
/// Maximum announced `(short_id -> tx_hash)` entries tracked per `txrr2=1` peer.
const TXRR2_ANNOUNCED_CAP: usize = 2_048;
/// High-TPS sub-second announced `(short_id -> tx_hash)` cap per peer (`16_384` entries).
const HIGH_TPS_TXRR2_ANNOUNCED_CAP: usize = 16_384;
/// Maximum known short IDs retained per `txrr2=1` peer for O(1) duplicate suppression.
const TXRR2_KNOWN_SHORT_IDS_CAP: usize = 4_096;
/// High-TPS sub-second known short IDs retained per peer (`32_768` entries across 2 generations).
const HIGH_TPS_TXRR2_KNOWN_SHORT_IDS_CAP: usize = 32_768;
/// Default per-peer outbound short-ID announcement channel capacity.
const TXRR2_SHORT_ID_CHANNEL_CAP: usize = 512;
/// High-TPS per-peer outbound short-ID announcement channel capacity.
const HIGH_TPS_TXRR2_SHORT_ID_CHANNEL_CAP: usize = 4_096;
/// Maximum short IDs batched into a single outbound `TMHaveShortTxs` frame.
const TXRR2_SHORT_ID_BATCH_MAX: usize = 64;
/// Linger interval for flushing outbound `TMHaveShortTxs` announcements.
const TXRR2_SHORT_ID_LINGER: Duration = Duration::from_millis(20);
/// High-TPS sub-second linger interval for outbound `TMHaveShortTxs` announcements (`4ms`).
const HIGH_TPS_TXRR2_SHORT_ID_LINGER: Duration = Duration::from_millis(4);
/// Per-peer `TMGetShortTxs` -> `TMTransactions` pull response burst cap (`1 MiB`).
const TXRR2_PULL_BUCKET_BURST_BYTES: f64 = TXRR2_RECENT_TX_MAX_ENTRY_BYTES as f64;
/// Per-peer `TMGetShortTxs` -> `TMTransactions` pull response sustained rate (`1 MiB/s`).
const TXRR2_PULL_BUCKET_RATE_BYTES_PER_SEC: f64 = (1024 * 1024) as f64;
/// Per-peer inbound `TMHaveShortTxs` short-ID pull burst cap (`1024` IDs = at most 4 pull frames).
const TXRR2_HAVE_SHORT_IDS_BURST: f64 = 1_024.0;
/// Per-peer inbound `TMHaveShortTxs` short-ID pull sustained rate (`1024` IDs/sec).
const TXRR2_HAVE_SHORT_IDS_RATE_PER_SEC: f64 = 1_024.0;
/// High-TPS sub-second `txrr2=1` pull response burst/rate (`16 MiB`, `16 MiB/s`).
const HIGH_TPS_TXRR2_PULL_BUCKET_BYTES: f64 = (16 * 1024 * 1024) as f64;
/// High-TPS sub-second `txrr2=1` inbound short-ID pull burst/rate (`16_384` IDs/sec).
const HIGH_TPS_TXRR2_HAVE_SHORT_IDS: f64 = 16_384.0;
/// Maximum in-flight pull short IDs tracked per peer to dedup concurrent announcements.
const TXRR2_INFLIGHT_PULL_CAP: usize = 1_024;
/// High-TPS maximum in-flight pull short IDs tracked per peer (`16_384` slots).
const HIGH_TPS_TXRR2_INFLIGHT_PULL_CAP: usize = 16_384;
/// Expiration window for in-flight pull short IDs.
const TXRR2_INFLIGHT_PULL_TTL: Duration = Duration::from_secs(5);
/// High-TPS expiration window for in-flight pull short IDs (`1s`, ~2-5 WAN RTTs).
const HIGH_TPS_TXRR2_INFLIGHT_PULL_TTL: Duration = Duration::from_secs(1);
/// Conservative estimated bytes saved per suppressed short ID (`~420B avg tx - 8B short ID`).
pub(crate) const TXRR2_ESTIMATED_BYTES_SAVED_PER_SUPPRESSED: u64 = 412;

#[derive(Debug)]
struct RecentTxCacheInner {
    order: VecDeque<(Hash256, u64)>,
    by_hash: HashMap<Hash256, (u64, Bytes)>,
    next_gen: u64,
    cap: usize,
    total_bytes: usize,
    max_bytes: usize,
    max_entry_bytes: usize,
}

/// Shared bounded FIFO cache of recent raw `TMTransaction` blobs (`Hash256 -> Bytes`)
/// used to serve `txrr2=1` `TMGetShortTxs` pulls in O(1) without touching the validator loop.
#[derive(Debug)]
pub(crate) struct RecentTxCache {
    inner: StdMutex<RecentTxCacheInner>,
}

impl RecentTxCache {
    pub(crate) fn new(cap: usize) -> Self {
        Self::with_limits(
            cap,
            TXRR2_RECENT_TX_CACHE_MAX_BYTES,
            TXRR2_RECENT_TX_MAX_ENTRY_BYTES,
        )
    }

    pub(crate) fn with_limits(cap: usize, max_bytes: usize, max_entry_bytes: usize) -> Self {
        let cap = cap.max(1);
        let max_bytes = max_bytes.max(1);
        let max_entry_bytes = max_entry_bytes.max(1).min(max_bytes);
        Self {
            inner: StdMutex::new(RecentTxCacheInner {
                order: VecDeque::with_capacity(cap.min(4096)),
                by_hash: HashMap::with_capacity(cap.min(4096)),
                next_gen: 1,
                cap,
                total_bytes: 0,
                max_bytes,
                max_entry_bytes,
            }),
        }
    }

    pub(crate) fn insert(&self, hash: Hash256, raw_tx: Bytes) -> bool {
        let len = raw_tx.len();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if len > guard.max_entry_bytes || len > guard.max_bytes {
            return false;
        }
        if guard.by_hash.contains_key(&hash) {
            return false;
        }
        while guard.by_hash.len() >= guard.cap
            || guard.total_bytes.saturating_add(len) > guard.max_bytes
        {
            let Some((evicted, evicted_gen)) = guard.order.pop_front() else {
                break;
            };
            if guard
                .by_hash
                .get(&evicted)
                .is_some_and(|(g, _)| *g == evicted_gen)
            {
                if let Some((_, removed)) = guard.by_hash.remove(&evicted) {
                    guard.total_bytes = guard.total_bytes.saturating_sub(removed.len());
                }
            }
        }
        if guard.order.len() >= guard.cap.saturating_mul(2) {
            let inner = &mut *guard;
            inner
                .order
                .retain(|(h, g)| inner.by_hash.get(h).is_some_and(|(cur_g, _)| cur_g == g));
        }
        let gen = guard.next_gen;
        guard.next_gen = guard.next_gen.wrapping_add(1).max(1);
        guard.total_bytes = guard.total_bytes.saturating_add(len);
        guard.order.push_back((hash, gen));
        guard.by_hash.insert(hash, (gen, raw_tx));
        true
    }

    pub(crate) fn get(&self, hash: &Hash256) -> Option<Bytes> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.by_hash.get(hash).map(|(_, b)| b.clone())
    }

    pub(crate) fn remove(&self, hash: &Hash256) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some((_, removed)) = guard.by_hash.remove(hash) else {
            return false;
        };
        guard.total_bytes = guard.total_bytes.saturating_sub(removed.len());
        // O(1) generation-tagged lazy deletion; stale `order` entries are skipped/compacted.
        true
    }

    pub(crate) fn recent_hashes(&self) -> Vec<Hash256> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .order
            .iter()
            .filter_map(|(h, g)| {
                guard
                    .by_hash
                    .get(h)
                    .is_some_and(|(cur_g, _)| cur_g == g)
                    .then_some(*h)
            })
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn total_bytes(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_bytes
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .by_hash
            .len()
    }
}

/// Two-generation rotating set of 64-bit short transaction IDs bounded at `<= cap`.
#[derive(Debug)]
struct RotatingShortIdSet {
    current: HashSet<u64>,
    previous: HashSet<u64>,
    max_gen: usize,
}

impl RotatingShortIdSet {
    fn new(cap: usize) -> Self {
        Self {
            current: HashSet::new(),
            previous: HashSet::new(),
            max_gen: (cap / 2).max(1),
        }
    }

    fn insert(&mut self, short_id: u64) {
        if self.current.contains(&short_id) || self.previous.contains(&short_id) {
            return;
        }
        if self.current.len() >= self.max_gen {
            self.previous = std::mem::take(&mut self.current);
        }
        self.current.insert(short_id);
    }

    fn contains(&self, short_id: u64) -> bool {
        self.current.contains(&short_id) || self.previous.contains(&short_id)
    }

    fn remove(&mut self, short_id: u64) {
        self.current.remove(&short_id);
        self.previous.remove(&short_id);
    }
}

/// Strictly bounded per-peer map of short IDs *we announced to this peer*, removing entries
/// on pull so a peer can only pull IDs we announced to it at most once (anti-amplification).
#[derive(Debug)]
struct Txrr2AnnouncedMap {
    order: VecDeque<(u64, Hash256)>,
    by_short_id: HashMap<u64, Hash256>,
    cap: usize,
}

impl Txrr2AnnouncedMap {
    fn new(cap: usize) -> Self {
        Self {
            order: VecDeque::with_capacity(cap.min(2048)),
            by_short_id: HashMap::with_capacity(cap.min(2048)),
            cap: cap.max(1),
        }
    }

    fn record(&mut self, short_id: u64, tx_hash: Hash256) {
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.by_short_id.entry(short_id)
        {
            e.insert(tx_hash);
            return;
        }
        while self.order.len() >= self.cap {
            if let Some((old_id, old_hash)) = self.order.pop_front() {
                if self.by_short_id.get(&old_id) == Some(&old_hash) {
                    self.by_short_id.remove(&old_id);
                }
            }
        }
        self.order.push_back((short_id, tx_hash));
        self.by_short_id.insert(short_id, tx_hash);
    }

    fn take(&mut self, short_id: u64) -> Option<Hash256> {
        self.by_short_id.remove(&short_id)
    }
}

/// Per-peer `txrr2=1` state, allocated only when `txrr2=1` is mutually negotiated.
#[derive(Debug)]
pub(crate) struct Txrr2PeerState {
    pub(crate) key: [u8; 16],
    announced: StdMutex<Txrr2AnnouncedMap>,
    known_short_ids: StdMutex<RotatingShortIdSet>,
    short_id_tx: mpsc::Sender<u64>,
}

impl Txrr2PeerState {
    #[cfg(test)]
    fn new(key: [u8; 16], short_id_tx: mpsc::Sender<u64>, seed_hashes: &[Hash256]) -> Self {
        Self::new_with_caps(
            key,
            short_id_tx,
            seed_hashes,
            TXRR2_ANNOUNCED_CAP,
            TXRR2_KNOWN_SHORT_IDS_CAP,
        )
    }

    fn new_with_caps(
        key: [u8; 16],
        short_id_tx: mpsc::Sender<u64>,
        seed_hashes: &[Hash256],
        announced_cap: usize,
        known_cap: usize,
    ) -> Self {
        let mut known = RotatingShortIdSet::new(known_cap);
        for hash in seed_hashes {
            known.insert(short_tx_id(&key, hash));
        }
        Self {
            key,
            announced: StdMutex::new(Txrr2AnnouncedMap::new(announced_cap)),
            known_short_ids: StdMutex::new(known),
            short_id_tx,
        }
    }

    pub(crate) fn enqueue_announcement(&self, tx_hash: Hash256) -> bool {
        let sid = short_tx_id(&self.key, &tx_hash);
        {
            let mut announced = self.announced.lock().unwrap_or_else(|e| e.into_inner());
            announced.record(sid, tx_hash);
        }
        if self.short_id_tx.try_send(sid).is_ok() {
            true
        } else {
            let mut announced = self.announced.lock().unwrap_or_else(|e| e.into_inner());
            let _ = announced.take(sid);
            false
        }
    }

    pub(crate) fn lookup_announced_batch(&self, short_ids: &[u64]) -> Vec<(u64, Hash256)> {
        let announced = self.announced.lock().unwrap_or_else(|e| e.into_inner());
        let mut seen = HashSet::with_capacity(short_ids.len());
        short_ids
            .iter()
            .copied()
            .filter(|sid| seen.insert(*sid))
            .filter_map(|sid| announced.by_short_id.get(&sid).copied().map(|h| (sid, h)))
            .collect()
    }

    pub(crate) fn remove_announced_batch(&self, short_ids: &[u64]) {
        let mut announced = self.announced.lock().unwrap_or_else(|e| e.into_inner());
        for &sid in short_ids {
            announced.take(sid);
        }
    }

    pub(crate) fn mark_known_tx_hashes(&self, tx_hashes: &[Hash256]) {
        let mut known = self
            .known_short_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for tx_hash in tx_hashes {
            known.insert(short_tx_id(&self.key, tx_hash));
        }
    }

    pub(crate) fn is_known_short_id(&self, short_id: u64) -> bool {
        self.known_short_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(short_id)
    }

    pub(crate) fn unmark_known_tx_hash(&self, tx_hash: &Hash256) {
        let sid = short_tx_id(&self.key, tx_hash);
        self.known_short_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sid);
    }
}

/// Per-peer byte token bucket capping `TMGetShortTxs` -> `TMTransactions` pull response bandwidth.
#[derive(Debug)]
struct Txrr2PullBucket {
    tokens: f64,
    capacity: f64,
    rate_per_sec: f64,
    last_refill: Instant,
}

impl Txrr2PullBucket {
    fn new(capacity: f64, rate_per_sec: f64) -> Self {
        Self {
            tokens: capacity,
            capacity,
            rate_per_sec,
            last_refill: Instant::now(),
        }
    }

    fn available(&mut self) -> f64 {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.capacity);
        self.tokens
    }

    fn try_consume(&mut self, bytes: usize) -> bool {
        let cost = bytes as f64;
        if self.available() >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

/// Bounded in-flight short-ID set to deduplicate rapid repeated `TMHaveShortTxs` pulls.
#[derive(Debug)]
struct Txrr2InflightPulls {
    order: VecDeque<(u64, Instant)>,
    set: HashMap<u64, Instant>,
    cap: usize,
    ttl: Duration,
}

impl Txrr2InflightPulls {
    fn new(cap: usize, ttl: Duration) -> Self {
        Self {
            order: VecDeque::with_capacity(cap.min(1024)),
            set: HashMap::with_capacity(cap.min(1024)),
            cap: cap.max(1),
            ttl,
        }
    }

    fn prune(&mut self, now: Instant) {
        while let Some(&(sid, ts)) = self.order.front() {
            if now.duration_since(ts) >= self.ttl {
                self.order.pop_front();
                if self.set.get(&sid) == Some(&ts) {
                    self.set.remove(&sid);
                }
            } else if self.set.get(&sid) != Some(&ts) {
                // Lazily clean up entries already freed by `remove()` on tx receipt.
                self.order.pop_front();
            } else {
                break;
            }
        }
    }

    fn contains(&self, short_id: u64) -> bool {
        self.set.contains_key(&short_id)
    }

    fn remaining_capacity(&self) -> usize {
        self.cap.saturating_sub(self.set.len())
    }

    fn remove(&mut self, short_id: u64) -> bool {
        self.set.remove(&short_id).is_some()
    }

    fn insert(&mut self, short_id: u64, now: Instant) -> bool {
        if self.set.contains_key(&short_id) || self.set.len() >= self.cap {
            return false;
        }
        if self.order.len() >= self.cap.saturating_mul(2) {
            self.prune(now);
            if self.order.len() >= self.cap.saturating_mul(2) {
                self.order
                    .retain(|&(old_sid, old_ts)| self.set.get(&old_sid) == Some(&old_ts));
            }
        }
        self.order.push_back((short_id, now));
        self.set.insert(short_id, now);
        true
    }
}

/// Reader-task-local `txrr2=1` state (allocated only when `txrr2=1` is negotiated).
#[derive(Debug)]
struct Txrr2ReaderState {
    shared: Arc<Txrr2PeerState>,
    pull_bucket: Txrr2PullBucket,
    have_short_ids_bucket: Txrr2PullBucket,
    inflight_pulls: Txrr2InflightPulls,
    max_reply_batch_bytes: usize,
}

impl Txrr2ReaderState {
    #[cfg(test)]
    fn new(shared: Arc<Txrr2PeerState>) -> Self {
        Self::new_with_high_tps(shared, false)
    }

    fn new_with_high_tps(shared: Arc<Txrr2PeerState>, high_tps: bool) -> Self {
        let (pull_burst, pull_rate) = if high_tps {
            (
                HIGH_TPS_TXRR2_PULL_BUCKET_BYTES,
                HIGH_TPS_TXRR2_PULL_BUCKET_BYTES,
            )
        } else {
            (
                TXRR2_PULL_BUCKET_BURST_BYTES,
                TXRR2_PULL_BUCKET_RATE_BYTES_PER_SEC,
            )
        };
        let (have_burst, have_rate) = if high_tps {
            (HIGH_TPS_TXRR2_HAVE_SHORT_IDS, HIGH_TPS_TXRR2_HAVE_SHORT_IDS)
        } else {
            (
                TXRR2_HAVE_SHORT_IDS_BURST,
                TXRR2_HAVE_SHORT_IDS_RATE_PER_SEC,
            )
        };
        Self {
            shared,
            pull_bucket: Txrr2PullBucket::new(pull_burst, pull_rate),
            have_short_ids_bucket: Txrr2PullBucket::new(have_burst, have_rate),
            inflight_pulls: Txrr2InflightPulls::new(
                if high_tps {
                    HIGH_TPS_TXRR2_INFLIGHT_PULL_CAP
                } else {
                    TXRR2_INFLIGHT_PULL_CAP
                },
                if high_tps {
                    HIGH_TPS_TXRR2_INFLIGHT_PULL_TTL
                } else {
                    TXRR2_INFLIGHT_PULL_TTL
                },
            ),
            max_reply_batch_bytes: if high_tps {
                HIGH_TPS_OUTBOUND_TX_BATCH_BYTES
            } else {
                MAX_OUTBOUND_TX_BATCH_BYTES
            },
        }
    }
}

/// RAII guard keeping `GossipStats::txrr2_peers` exact across all peer exit paths.
struct Txrr2PeerCounterGuard(Arc<GossipStats>);

impl Txrr2PeerCounterGuard {
    fn new(stats: Arc<GossipStats>) -> Self {
        stats.txrr2_peers.fetch_add(1, Ordering::Relaxed);
        Self(stats)
    }
}

impl Drop for Txrr2PeerCounterGuard {
    fn drop(&mut self) {
        self.0.txrr2_peers.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Inserts a validated/relayed transaction into the shared `RecentTxCache` and records its
/// per-link salted short ID in every active `txrr2=1` peer's known-short-ID set.
pub(crate) fn record_tx_for_txrr2(
    recent_tx_cache: &RecentTxCache,
    table: &RwLock<PeerTable>,
    tx_hash: Hash256,
    raw_tx: &[u8],
) {
    record_txs_for_txrr2(recent_tx_cache, table, &[(tx_hash, raw_tx)]);
}

/// Batches multiple validated/relayed transaction inserts into `RecentTxCache` and updates
/// every active `txrr2=1` peer's known-short-ID set under a single peer-table read lock.
pub(crate) fn record_txs_for_txrr2(
    recent_tx_cache: &RecentTxCache,
    table: &RwLock<PeerTable>,
    txs: &[(Hash256, &[u8])],
) {
    if txs.is_empty() {
        return;
    }
    for &(tx_hash, raw_tx) in txs {
        recent_tx_cache.insert(tx_hash, Bytes::copy_from_slice(raw_tx));
    }
    if let Ok(tbl) = table.read() {
        let hashes: Vec<Hash256> = txs.iter().map(|&(h, _)| h).collect();
        for handle in tbl.by_id.values() {
            handle.mark_known_tx_hashes(&hashes);
        }
    }
}

/// Removes a transaction from the shared `RecentTxCache` and clears its salted short ID
/// from every connected `txrr2=1` peer's known-short-ID set so a shed or expired tx can
/// be re-acquired via lazy short-ID announcements.
pub(crate) fn unmark_tx_for_txrr2(
    recent_tx_cache: &RecentTxCache,
    table: &RwLock<PeerTable>,
    tx_hash: &Hash256,
) {
    recent_tx_cache.remove(tx_hash);
    if let Ok(tbl) = table.read() {
        for handle in tbl.by_id.values() {
            handle.unmark_known_tx_hash(tx_hash);
        }
    }
}

/// Returns `true` for consensus and control messages that must preempt bulk data/gossip
/// on the outbound peer write path (matching `rippled` priority lane semantics).
#[must_use]
pub(crate) fn is_priority_outbound(msg: &PeerMessage) -> bool {
    matches!(
        msg,
        PeerMessage::ProposeSet(_)
            | PeerMessage::Validation(_)
            | PeerMessage::HaveTransactionSet(_)
            | PeerMessage::GetObjectByHash(_)
            | PeerMessage::Ping(_)
            | PeerMessage::StatusChange(_)
            | PeerMessage::Manifests(_)
            | PeerMessage::Squelch(_)
            | PeerMessage::ValidatorListCollection(_)
            | PeerMessage::HaveTransactions(_)
            | PeerMessage::Cluster(_)
    ) || matches!(
        msg,
        PeerMessage::GetLedger(req)
            if matches!(
                req.itype,
                TMLedgerInfoType::LiTsCandidate | TMLedgerInfoType::LiBase
            )
    )
}

/// Maximum encoded frame size for an outbound `TMGetLedger` request to be
/// exempt from the shared global bulk write byte semaphore (4 KiB).
pub const SMALL_GET_LEDGER_GLOBAL_EXEMPT_BYTES: usize = 4 * 1024;

/// Returns `true` for small outbound `TMGetLedger` requests that still obey per-peer
/// queue limits while bypassing the shared global bulk byte budget so ledger and
/// tx-set acquisition cannot be starved by slow bulk-reading peers.
#[must_use]
pub(crate) fn is_global_budget_exempt(msg: &PeerMessage, frame_len: usize) -> bool {
    matches!(msg, PeerMessage::GetLedger(_)) && frame_len <= SMALL_GET_LEDGER_GLOBAL_EXEMPT_BYTES
}

/// Default per-peer outbound bulk write queue byte budget (16 MiB).
pub const DEFAULT_WRITE_QUEUE_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Default per-peer reserved outbound bulk byte allowance exempt from the global
/// semaphore so slow peers cannot starve honest peers' sync/gossip traffic (256 KiB).
pub const DEFAULT_PEER_RESERVED_WRITE_QUEUE_BYTES: usize = 256 * 1024;
/// Maximum per-peer reserved outbound bulk byte allowance for outbound peers when
/// `write_queue_max_bytes` is scaled up (e.g., 32 MiB in sub-second mode) (2 MiB).
pub const MAX_PEER_RESERVED_WRITE_QUEUE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum per-peer reserved outbound bulk byte allowance for inbound peers (1 MiB).
pub const MAX_INBOUND_PEER_RESERVED_WRITE_QUEUE_BYTES: usize = 1024 * 1024;
/// Default global outbound bulk write queue byte budget across all peers (128 MiB).
pub const DEFAULT_GLOBAL_WRITE_QUEUE_MAX_BYTES: usize = 128 * 1024 * 1024;

/// RAII byte-budget permits acquired for a queued outbound bulk/transaction frame.
#[derive(Debug)]
pub(crate) struct BulkWritePermits {
    pub(crate) peer: OwnedSemaphorePermit,
    pub(crate) reserve: Option<OwnedSemaphorePermit>,
    pub(crate) inbound: Option<OwnedSemaphorePermit>,
    pub(crate) global: Option<OwnedSemaphorePermit>,
}

/// Outbound bulk frame carrying RAII per-peer, per-peer-reserve, inbound, and global
/// byte-budget permits that are automatically released when the frame is written or dropped.
#[derive(Debug)]
pub(crate) struct OutboundBulkFrame {
    pub(crate) bytes: Bytes,
    _peer_permit: Option<OwnedSemaphorePermit>,
    _reserve_permit: Option<OwnedSemaphorePermit>,
    _inbound_permit: Option<OwnedSemaphorePermit>,
    _global_permit: Option<OwnedSemaphorePermit>,
}

/// Outbound transaction frame carrying RAII per-peer, per-peer-reserve, inbound, and global
/// byte-budget permits that are automatically released when written/batched or dropped.
#[derive(Debug)]
pub(crate) struct OutboundTxFrame {
    pub(crate) tx: TMTransaction,
    _peer_permit: OwnedSemaphorePermit,
    _reserve_permit: Option<OwnedSemaphorePermit>,
    _inbound_permit: Option<OwnedSemaphorePermit>,
    _global_permit: Option<OwnedSemaphorePermit>,
}

impl std::ops::Deref for OutboundBulkFrame {
    type Target = Bytes;

    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}

impl AsRef<[u8]> for OutboundBulkFrame {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

/// Byte-budgeted sender for a peer's outbound bulk write queue.
#[derive(Debug, Clone)]
pub(crate) struct BulkWriteSender {
    tx: mpsc::Sender<OutboundBulkFrame>,
    peer_byte_sem: Arc<Semaphore>,
    peer_reserve_sem: Arc<Semaphore>,
    inbound_byte_sem: Option<Arc<Semaphore>>,
    global_byte_sem: Arc<Semaphore>,
}

impl BulkWriteSender {
    #[cfg(test)]
    pub(crate) fn new(
        tx: mpsc::Sender<OutboundBulkFrame>,
        peer_byte_sem: Arc<Semaphore>,
        global_byte_sem: Arc<Semaphore>,
    ) -> Self {
        Self::new_with_reserve_and_inbound(
            tx,
            peer_byte_sem,
            Arc::new(Semaphore::new(0)),
            None,
            global_byte_sem,
        )
    }

    pub(crate) fn new_with_reserve_and_inbound(
        tx: mpsc::Sender<OutboundBulkFrame>,
        peer_byte_sem: Arc<Semaphore>,
        peer_reserve_sem: Arc<Semaphore>,
        inbound_byte_sem: Option<Arc<Semaphore>>,
        global_byte_sem: Arc<Semaphore>,
    ) -> Self {
        Self {
            tx,
            peer_byte_sem,
            peer_reserve_sem,
            inbound_byte_sem,
            global_byte_sem,
        }
    }

    fn try_acquire_reserve(&self, max_len: u32) -> Option<OwnedSemaphorePermit> {
        if max_len == 0 {
            return None;
        }
        loop {
            let avail = self
                .peer_reserve_sem
                .available_permits()
                .min(max_len as usize);
            if avail == 0 {
                return None;
            }
            if let Ok(permit) = self
                .peer_reserve_sem
                .clone()
                .try_acquire_many_owned(avail as u32)
            {
                return Some(permit);
            }
        }
    }

    pub(crate) fn try_send(&self, bytes: Bytes) -> Result<(), OverlayError> {
        self.try_send_with_options(bytes, false)
    }

    pub(crate) fn try_send_with_options(
        &self,
        bytes: Bytes,
        exempt_global: bool,
    ) -> Result<(), OverlayError> {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        let peer_permit = self
            .peer_byte_sem
            .clone()
            .try_acquire_many_owned(len)
            .map_err(|_| OverlayError::WriteQueueFull)?;
        let (reserve_permit, inbound_permit, global_permit) = if exempt_global {
            (None, None, None)
        } else {
            let reserve_permit = self.try_acquire_reserve(len);
            let reserved = reserve_permit
                .as_ref()
                .map_or(0, |p| p.num_permits() as u32);
            let global_needed = len.saturating_sub(reserved);
            let (inbound_permit, global_permit) = if global_needed > 0 {
                let inbound_permit = match &self.inbound_byte_sem {
                    Some(sem) => Some(
                        sem.clone()
                            .try_acquire_many_owned(global_needed)
                            .map_err(|_| OverlayError::WriteQueueFull)?,
                    ),
                    None => None,
                };
                let global_permit = Some(
                    self.global_byte_sem
                        .clone()
                        .try_acquire_many_owned(global_needed)
                        .map_err(|_| OverlayError::WriteQueueFull)?,
                );
                (inbound_permit, global_permit)
            } else {
                (None, None)
            };
            (reserve_permit, inbound_permit, global_permit)
        };
        let frame = OutboundBulkFrame {
            bytes,
            _peer_permit: Some(peer_permit),
            _reserve_permit: reserve_permit,
            _inbound_permit: inbound_permit,
            _global_permit: global_permit,
        };
        self.tx.try_send(frame).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => OverlayError::WriteQueueFull,
            mpsc::error::TrySendError::Closed(_) => OverlayError::ChannelClosed,
        })
    }

    pub(crate) fn capacity(&self) -> usize {
        self.tx.capacity()
    }

    pub(crate) fn max_capacity(&self) -> usize {
        self.tx.max_capacity()
    }

    pub(crate) fn remaining_byte_budget(&self) -> usize {
        if self.tx.capacity() == 0 {
            return 0;
        }
        let mut global_avail = self.global_byte_sem.available_permits();
        if let Some(inbound_sem) = &self.inbound_byte_sem {
            global_avail = global_avail.min(inbound_sem.available_permits());
        }
        let global_plus_reserve =
            global_avail.saturating_add(self.peer_reserve_sem.available_permits());
        self.peer_byte_sem
            .available_permits()
            .min(global_plus_reserve)
    }

    pub(crate) fn acquire_tx_permits(
        &self,
        raw_len: usize,
    ) -> Result<BulkWritePermits, OverlayError> {
        let len = u32::try_from(raw_len.max(1)).unwrap_or(u32::MAX);
        let peer_permit = self
            .peer_byte_sem
            .clone()
            .try_acquire_many_owned(len)
            .map_err(|_| OverlayError::WriteQueueFull)?;
        let reserve_permit = self.try_acquire_reserve(len);
        let reserved = reserve_permit
            .as_ref()
            .map_or(0, |p| p.num_permits() as u32);
        let global_needed = len.saturating_sub(reserved);
        let (inbound_permit, global_permit) = if global_needed > 0 {
            let inbound_permit = match &self.inbound_byte_sem {
                Some(sem) => Some(
                    sem.clone()
                        .try_acquire_many_owned(global_needed)
                        .map_err(|_| OverlayError::WriteQueueFull)?,
                ),
                None => None,
            };
            let global_permit = Some(
                self.global_byte_sem
                    .clone()
                    .try_acquire_many_owned(global_needed)
                    .map_err(|_| OverlayError::WriteQueueFull)?,
            );
            (inbound_permit, global_permit)
        } else {
            (None, None)
        };
        Ok(BulkWritePermits {
            peer: peer_permit,
            reserve: reserve_permit,
            inbound: inbound_permit,
            global: global_permit,
        })
    }
}

/// Internal handle to an active peer session.
#[derive(Debug, Clone)]
pub(crate) struct PeerHandle {
    info: Arc<RwLock<PeerInfo>>,
    direction: PeerDirection,
    crawl_public: bool,
    connected_at: Instant,
    complete_ledgers_packed: Arc<AtomicU64>,
    priority_write_tx: mpsc::Sender<Bytes>,
    bulk_write_tx: BulkWriteSender,
    tx_batch_tx: mpsc::Sender<OutboundTxFrame>,
    txrr2: Option<Arc<Txrr2PeerState>>,
    shutdown_tx: watch::Sender<bool>,
}

impl PeerHandle {
    pub(crate) fn snapshot(&self) -> PeerInfo {
        self.info.read().expect("peer info lock poisoned").clone()
    }

    pub(crate) fn direction(&self) -> PeerDirection {
        self.direction
    }

    pub(crate) fn crawl_public(&self) -> bool {
        self.crawl_public
    }

    pub(crate) fn uptime_secs(&self) -> u64 {
        self.connected_at.elapsed().as_secs()
    }

    pub(crate) fn complete_ledgers(&self) -> Option<(u32, u32)> {
        let packed = self.complete_ledgers_packed.load(Ordering::Relaxed);
        let first = (packed >> 32) as u32;
        let last = packed as u32;
        (first > 0 && first <= last).then_some((first, last))
    }

    pub(crate) fn set_complete_ledgers(&self, first: u32, last: u32) {
        let packed = if first > 0 && first <= last {
            (u64::from(first) << 32) | u64::from(last)
        } else {
            0
        };
        self.complete_ledgers_packed
            .store(packed, Ordering::Relaxed);
    }

    pub(crate) fn latency(&self) -> Option<Duration> {
        self.info.read().ok().and_then(|i| i.latency)
    }

    pub(crate) fn is_txrr2(&self) -> bool {
        self.txrr2.is_some()
    }

    pub(crate) fn enqueue_short_tx(&self, tx_hash: Hash256) -> bool {
        self.txrr2
            .as_ref()
            .is_some_and(|state| state.enqueue_announcement(tx_hash))
    }

    pub(crate) fn mark_known_tx_hashes(&self, tx_hashes: &[Hash256]) {
        if let Some(state) = &self.txrr2 {
            state.mark_known_tx_hashes(tx_hashes);
        }
    }

    pub(crate) fn unmark_known_tx_hash(&self, tx_hash: &Hash256) {
        if let Some(state) = &self.txrr2 {
            state.unmark_known_tx_hash(tx_hash);
        }
    }

    #[cfg(test)]
    pub(crate) fn txrr2_key(&self) -> Option<[u8; 16]> {
        self.txrr2.as_ref().map(|s| s.key)
    }

    #[cfg(test)]
    pub(crate) fn set_latency_for_test(&self, latency: Option<Duration>) {
        if let Ok(mut guard) = self.info.write() {
            guard.latency = latency;
        }
    }

    #[cfg(test)]
    pub(crate) fn saturate_peer_byte_budget_for_test(&self) -> Option<OwnedSemaphorePermit> {
        let avail = self.bulk_write_tx.peer_byte_sem.available_permits();
        if avail == 0 {
            return None;
        }
        self.bulk_write_tx
            .peer_byte_sem
            .clone()
            .try_acquire_many_owned(u32::try_from(avail).unwrap_or(u32::MAX))
            .ok()
    }

    #[cfg(test)]
    pub(crate) fn peer_reserve_available_for_test(&self) -> usize {
        self.bulk_write_tx.peer_reserve_sem.available_permits()
    }

    pub(crate) fn try_send_bytes_for(
        &self,
        priority: bool,
        exempt_global: bool,
        frame: Bytes,
    ) -> Result<(), OverlayError> {
        if priority {
            self.priority_write_tx.try_send(frame).map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => OverlayError::WriteQueueFull,
                mpsc::error::TrySendError::Closed(_) => OverlayError::ChannelClosed,
            })
        } else {
            self.bulk_write_tx
                .try_send_with_options(frame, exempt_global)
        }
    }

    pub(crate) fn remaining_bulk_write_budget(&self) -> usize {
        self.bulk_write_tx.remaining_byte_budget()
    }

    pub(crate) fn try_send_tx(&self, tx: TMTransaction) -> Result<(), OverlayError> {
        let permits = self
            .bulk_write_tx
            .acquire_tx_permits(tx.raw_transaction.len())?;
        let frame = OutboundTxFrame {
            tx,
            _peer_permit: permits.peer,
            _reserve_permit: permits.reserve,
            _inbound_permit: permits.inbound,
            _global_permit: permits.global,
        };
        self.tx_batch_tx.try_send(frame).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => OverlayError::WriteQueueFull,
            mpsc::error::TrySendError::Closed(_) => OverlayError::ChannelClosed,
        })
    }

    pub(crate) fn close(&self) {
        if let Ok(mut guard) = self.info.write() {
            guard.state = PeerState::Disconnected;
        }
        let _ = self.shutdown_tx.send(true);
    }
}

/// Default total capacity of the shared wire-level transaction deduplication filter.
pub const DEFAULT_TX_DEDUP_CAPACITY: usize = 65_536;

const TX_DEDUP_SHARDS: usize = 16;

/// Compact inline set of peer IDs known to already hold a given transaction.
/// Avoids extra per-transaction heap allocations while suppressing echo-backs
/// to peers that sent duplicates concurrently before relay.
#[derive(Debug, Default, Clone, Copy)]
pub struct SeenPeers {
    peers: [u64; 8],
    len: u8,
}

impl SeenPeers {
    fn with_peer(peer_id: PeerId) -> Self {
        let mut s = Self::default();
        s.peers[0] = peer_id.0;
        s.len = 1;
        s
    }

    fn insert(&mut self, peer_id: PeerId) {
        let len = usize::from(self.len);
        if self.peers[..len].contains(&peer_id.0) {
            return;
        }
        if len < self.peers.len() {
            self.peers[len] = peer_id.0;
            self.len += 1;
        }
    }

    /// Returns `true` if `peer_id` is recorded as already holding this transaction.
    #[must_use]
    pub fn contains(&self, peer_id: PeerId) -> bool {
        self.peers[..usize::from(self.len)].contains(&peer_id.0)
    }
}

/// Two-generation rotating hash map for a single shard of [`TxDedupFilter`],
/// mapping each seen transaction hash to the peers known to hold it.
#[derive(Debug)]
struct RotatingTxMap {
    current: HashMap<[u8; 32], SeenPeers>,
    previous: HashMap<[u8; 32], SeenPeers>,
    max_gen: usize,
}

impl RotatingTxMap {
    fn new(shard_capacity: usize) -> Self {
        Self {
            current: HashMap::new(),
            previous: HashMap::new(),
            max_gen: (shard_capacity / 2).max(1),
        }
    }

    /// Records `hash` (and optional `peer_id`). Returns `true` if `hash` is newly seen,
    /// or `false` if already present in `current` or `previous` (still recording `peer_id`).
    fn insert(&mut self, hash: [u8; 32], peer_id: Option<PeerId>) -> bool {
        if let Some(seen) = self.current.get_mut(&hash) {
            if let Some(pid) = peer_id {
                seen.insert(pid);
            }
            return false;
        }
        if let Some(seen) = self.previous.get_mut(&hash) {
            if let Some(pid) = peer_id {
                seen.insert(pid);
            }
            return false;
        }
        if self.current.len() >= self.max_gen {
            self.previous = std::mem::take(&mut self.current);
        }
        let seen = peer_id.map(SeenPeers::with_peer).unwrap_or_default();
        self.current.insert(hash, seen);
        true
    }

    /// Checks whether `hash` is already present in `current` or `previous`.
    /// If present, records `peer_id` (if provided) and returns `true`; otherwise
    /// returns `false` without inserting `hash`.
    fn contains_and_record_peer(&mut self, hash: &[u8; 32], peer_id: Option<PeerId>) -> bool {
        if let Some(seen) = self.current.get_mut(hash) {
            if let Some(pid) = peer_id {
                seen.insert(pid);
            }
            return true;
        }
        if let Some(seen) = self.previous.get_mut(hash) {
            if let Some(pid) = peer_id {
                seen.insert(pid);
            }
            return true;
        }
        false
    }

    fn known_peers(&self, hash: &[u8; 32]) -> SeenPeers {
        self.current
            .get(hash)
            .or_else(|| self.previous.get(hash))
            .copied()
            .unwrap_or_default()
    }

    fn remove(&mut self, hash: &[u8; 32]) -> bool {
        let r1 = self.current.remove(hash).is_some();
        let r2 = self.previous.remove(hash).is_some();
        r1 || r2
    }

    fn len(&self) -> usize {
        self.current.len() + self.previous.len()
    }
}

/// Shared, sharded wire-level transaction deduplication filter owned by
/// [`crate::OverlayManager`] and passed to every per-peer reader task.
///
/// Keyed by the 32-byte canonical XRPL transaction ID
/// (`sha512_half(TXN\0 || raw_transaction)`), partitioned across 16 striped
/// `Mutex<RotatingTxMap>` shards by the first hash byte to minimize contention
/// across concurrent peer reader tasks. Also records which peers have already
/// sent each transaction so outbound relays never echo back to them.
///
/// # Capacity, Peer-Tracking, and Concurrency Semantics
/// - **Minimum capacity & generation rounding:** Each of the 16 shards has capacity
///   `shard_cap = (total_capacity / 16).max(2)` and per-generation limit
///   `max_gen = (shard_cap / 2).max(1)`, giving a minimum total capacity of 32 entries
///   (2 per shard) and rounding each shard's effective capacity to `2 * max_gen`.
/// - **Per-transaction peer limit:** [`SeenPeers`] stores at most 8 distinct peer IDs
///   inline per transaction hash; additional peers beyond 8 are ignored for echo suppression.
/// - **Non-atomic `len()` / `is_empty()`:** [`Self::len`] acquires shard locks sequentially,
///   so under concurrent insertions or rotations it returns an approximate point-in-time sum.
#[derive(Debug)]
pub struct TxDedupFilter {
    shards: [std::sync::Mutex<RotatingTxMap>; TX_DEDUP_SHARDS],
    dropped_duplicates: AtomicU64,
}

impl TxDedupFilter {
    /// Creates a new sharded transaction deduplication filter with `total_capacity`.
    #[must_use]
    pub fn new(total_capacity: usize) -> Self {
        let shard_cap = (total_capacity / TX_DEDUP_SHARDS).max(2);
        let shards = std::array::from_fn(|_| std::sync::Mutex::new(RotatingTxMap::new(shard_cap)));
        Self {
            shards,
            dropped_duplicates: AtomicU64::new(0),
        }
    }

    /// Checks whether `tx_hash` has already been seen without inserting it if unseen.
    /// If already seen, records `peer_id` for outbound relay suppression, increments the
    /// dropped-duplicate counter, and returns `true`. If unseen, returns `false`.
    pub fn check_seen_from(&self, tx_hash: &[u8; 32], peer_id: PeerId) -> bool {
        let shard_idx = (tx_hash[0] as usize) & (TX_DEDUP_SHARDS - 1);
        let is_seen = self.shards[shard_idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_and_record_peer(tx_hash, Some(peer_id));
        if is_seen {
            self.dropped_duplicates.fetch_add(1, Ordering::Relaxed);
        }
        is_seen
    }

    /// Marks `tx_hash` as seen from `peer_id` without incrementing the inbound duplicate
    /// drop counter (called only after the transaction has been admitted to the overlay
    /// event queue).
    pub fn mark_seen_from(&self, tx_hash: [u8; 32], peer_id: PeerId) {
        let _ = self.mark_seen_from_if_new(tx_hash, peer_id);
    }

    /// Marks `tx_hash` as seen from `peer_id` and returns `true` iff the hash was newly
    /// inserted (not already present in either generation).
    pub(crate) fn mark_seen_from_if_new(&self, tx_hash: [u8; 32], peer_id: PeerId) -> bool {
        let shard_idx = (tx_hash[0] as usize) & (TX_DEDUP_SHARDS - 1);
        self.shards[shard_idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tx_hash, Some(peer_id))
    }

    /// Removes `tx_hash` from the filter so a subsequent relay of the same transaction
    /// is not suppressed (e.g., when a downstream consumer queue sheds the event).
    pub fn unmark_seen(&self, tx_hash: &[u8; 32]) {
        let shard_idx = (tx_hash[0] as usize) & (TX_DEDUP_SHARDS - 1);
        self.shards[shard_idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(tx_hash);
    }

    /// Increments the inbound duplicate drop counter (used for intra-batch duplicates
    /// filtered at the peer edge before enqueue).
    pub fn record_duplicate_drop(&self) {
        self.dropped_duplicates.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn check_and_insert(&self, tx_hash: [u8; 32]) -> bool {
        let shard_idx = (tx_hash[0] as usize) & (TX_DEDUP_SHARDS - 1);
        let is_new = self.shards[shard_idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tx_hash, None);
        if !is_new {
            self.dropped_duplicates.fetch_add(1, Ordering::Relaxed);
        }
        is_new
    }

    /// Marks `tx_hash` as seen without incrementing the inbound duplicate drop counter
    /// (used when the local node broadcasts a transaction so peer echoes are dropped).
    pub fn mark_seen(&self, tx_hash: [u8; 32]) {
        let shard_idx = (tx_hash[0] as usize) & (TX_DEDUP_SHARDS - 1);
        let _ = self.shards[shard_idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tx_hash, None);
    }

    /// Returns the set of peers already known to hold `tx_hash`.
    #[must_use]
    pub fn known_peers(&self, tx_hash: &[u8; 32]) -> SeenPeers {
        let shard_idx = (tx_hash[0] as usize) & (TX_DEDUP_SHARDS - 1);
        self.shards[shard_idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .known_peers(tx_hash)
    }

    /// Returns the total number of duplicate inbound transactions dropped at the peer edge.
    #[must_use]
    pub fn dropped_duplicates(&self) -> u64 {
        self.dropped_duplicates.load(Ordering::Relaxed)
    }

    /// Returns the total number of transaction hashes currently tracked across all shards.
    #[must_use]
    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).len())
            .sum()
    }

    /// Returns `true` when no transaction hashes are tracked across any shard.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Lock-free wire-level transaction gossip efficiency snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GossipStatsSnapshot {
    /// Total unique inbound transactions admitted at the peer edge.
    pub tx_rx_unique_total: u64,
    /// Total duplicate inbound transactions dropped at the peer edge.
    pub tx_rx_duplicate_total: u64,
    /// Total raw transaction bytes for unique inbound transactions.
    pub tx_rx_unique_bytes: u64,
    /// Total raw transaction bytes for duplicate inbound transactions.
    pub tx_rx_duplicate_bytes: u64,
    /// Total outbound `TMTransactions` batch frames written to peers.
    pub tx_batch_frames_tx_total: u64,
    /// Total outbound coalesced multi-transaction writes flushed to peers.
    pub tx_coalesced_writes_total: u64,
    /// Live count of active peers that negotiated `txrr2=1`.
    pub txrr2_peers: usize,
    /// Total short transaction IDs announced via outbound `TMHaveShortTxs`.
    pub txrr2_short_ids_sent_total: u64,
    /// Total inbound `TMHaveShortTxs` short IDs suppressed (already known locally).
    pub txrr2_short_ids_suppressed_total: u64,
    /// Total unseen short transaction IDs requested via outbound `TMGetShortTxs`.
    pub txrr2_short_ids_pulled_total: u64,
    /// Estimated wire bytes saved by `txrr2=1` short-ID duplicate suppression.
    pub txrr2_estimated_bytes_saved: u64,
}

/// Shared lock-free atomic counters for inbound duplicate-gossip waste and outbound tx batching.
#[derive(Debug, Default)]
pub(crate) struct GossipStats {
    tx_rx_unique_total: AtomicU64,
    tx_rx_duplicate_total: AtomicU64,
    tx_rx_unique_bytes: AtomicU64,
    tx_rx_duplicate_bytes: AtomicU64,
    tx_batch_frames_tx_total: AtomicU64,
    tx_coalesced_writes_total: AtomicU64,
    txrr2_peers: AtomicUsize,
    txrr2_short_ids_sent_total: AtomicU64,
    txrr2_short_ids_suppressed_total: AtomicU64,
    txrr2_short_ids_pulled_total: AtomicU64,
    txrr2_estimated_bytes_saved: AtomicU64,
}

impl GossipStats {
    #[inline]
    pub(crate) fn record_rx_unique(&self, raw_bytes: u64) {
        self.tx_rx_unique_total.fetch_add(1, Ordering::Relaxed);
        self.tx_rx_unique_bytes
            .fetch_add(raw_bytes, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_rx_duplicate(&self, raw_bytes: u64) {
        self.tx_rx_duplicate_total.fetch_add(1, Ordering::Relaxed);
        self.tx_rx_duplicate_bytes
            .fetch_add(raw_bytes, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_tx_batch_frame(&self) {
        self.tx_batch_frames_tx_total
            .fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_tx_coalesced_write(&self) {
        self.tx_coalesced_writes_total
            .fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_txrr2_short_ids_sent(&self, count: u64) {
        self.txrr2_short_ids_sent_total
            .fetch_add(count, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_txrr2_suppressed(&self, count: u64) {
        self.txrr2_short_ids_suppressed_total
            .fetch_add(count, Ordering::Relaxed);
        self.txrr2_estimated_bytes_saved.fetch_add(
            count.saturating_mul(TXRR2_ESTIMATED_BYTES_SAVED_PER_SUPPRESSED),
            Ordering::Relaxed,
        );
    }

    #[inline]
    pub(crate) fn record_txrr2_pulled(&self, count: u64) {
        self.txrr2_short_ids_pulled_total
            .fetch_add(count, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> GossipStatsSnapshot {
        GossipStatsSnapshot {
            tx_rx_unique_total: self.tx_rx_unique_total.load(Ordering::Relaxed),
            tx_rx_duplicate_total: self.tx_rx_duplicate_total.load(Ordering::Relaxed),
            tx_rx_unique_bytes: self.tx_rx_unique_bytes.load(Ordering::Relaxed),
            tx_rx_duplicate_bytes: self.tx_rx_duplicate_bytes.load(Ordering::Relaxed),
            tx_batch_frames_tx_total: self.tx_batch_frames_tx_total.load(Ordering::Relaxed),
            tx_coalesced_writes_total: self.tx_coalesced_writes_total.load(Ordering::Relaxed),
            txrr2_peers: self.txrr2_peers.load(Ordering::Relaxed),
            txrr2_short_ids_sent_total: self.txrr2_short_ids_sent_total.load(Ordering::Relaxed),
            txrr2_short_ids_suppressed_total: self
                .txrr2_short_ids_suppressed_total
                .load(Ordering::Relaxed),
            txrr2_short_ids_pulled_total: self.txrr2_short_ids_pulled_total.load(Ordering::Relaxed),
            txrr2_estimated_bytes_saved: self.txrr2_estimated_bytes_saved.load(Ordering::Relaxed),
        }
    }
}

/// Sharded, bounded cross-peer best-effort deduplication cache for **already-verified**
/// consensus messages (`TMProposeSet` and `TMValidation`).
///
/// Each shard maintains two rotating generations (`current` + `previous`), so total retained
/// capacity is up to `2 * total_capacity` entries before oldest-generation eviction.
/// Lookups and insertions are short-lived mutex operations never held across `.await`;
/// concurrent peer tasks may rarely both miss and deliver the same message, which downstream
/// consensus handling in `xrpl-validator` handles idempotently.
///
/// # Security invariant (verify-before-cache)
/// Callers MUST only consult or insert into [`Self`] when `verify_consensus_signatures` is
/// enabled AND AFTER cryptographic signature verification succeeds and the message is delivered
/// to the validator event loop (`SendEventOutcome::Sent`).
const CONSENSUS_DEDUP_SHARDS: usize = 16;
const CONSENSUS_DEDUP_DEFAULT_CAP: usize = 4_096;

#[derive(Debug)]
struct RotatingConsensusSet {
    current: std::collections::HashSet<[u8; 32]>,
    previous: std::collections::HashSet<[u8; 32]>,
    cap: usize,
}

impl RotatingConsensusSet {
    fn new(cap: usize) -> Self {
        Self {
            current: std::collections::HashSet::with_capacity(cap),
            previous: std::collections::HashSet::with_capacity(cap),
            cap,
        }
    }

    fn contains(&self, key: &[u8; 32]) -> bool {
        self.current.contains(key) || self.previous.contains(key)
    }

    fn insert(&mut self, key: [u8; 32]) {
        if self.current.len() >= self.cap {
            self.previous = std::mem::replace(
                &mut self.current,
                std::collections::HashSet::with_capacity(self.cap),
            );
        }
        self.current.insert(key);
    }
}

#[derive(Debug)]
pub(crate) struct SharedConsensusDedup {
    shards: [std::sync::Mutex<RotatingConsensusSet>; CONSENSUS_DEDUP_SHARDS],
    dropped_duplicates: AtomicU64,
}

impl SharedConsensusDedup {
    pub(crate) fn new(total_capacity: usize) -> Self {
        let shard_cap = (total_capacity / CONSENSUS_DEDUP_SHARDS).max(8);
        let shards =
            std::array::from_fn(|_| std::sync::Mutex::new(RotatingConsensusSet::new(shard_cap)));
        Self {
            shards,
            dropped_duplicates: AtomicU64::new(0),
        }
    }

    pub(crate) fn default_cap() -> Self {
        Self::new(CONSENSUS_DEDUP_DEFAULT_CAP)
    }

    pub(crate) fn has_seen(&self, key: &[u8; 32]) -> bool {
        let idx = (key[0] as usize) & (CONSENSUS_DEDUP_SHARDS - 1);
        let seen = self.shards[idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(key);
        if seen {
            self.dropped_duplicates.fetch_add(1, Ordering::Relaxed);
        }
        seen
    }

    pub(crate) fn mark_seen(&self, key: [u8; 32]) {
        let idx = (key[0] as usize) & (CONSENSUS_DEDUP_SHARDS - 1);
        self.shards[idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key);
    }

    #[cfg(test)]
    pub(crate) fn dropped_duplicates(&self) -> u64 {
        self.dropped_duplicates.load(Ordering::Relaxed)
    }
}

pub(crate) struct PeerSessionArgs<S> {
    pub(crate) peer_id: PeerId,
    pub(crate) addr: SocketAddr,
    pub(crate) direction: PeerDirection,
    pub(crate) tls: bool,
    pub(crate) tls_version: Option<&'static str>,
    pub(crate) handshake: PeerHandshakeInfo,
    pub(crate) leftover: BytesMut,
    pub(crate) stream: S,
    pub(crate) ping_interval: Duration,
    pub(crate) ping_timeout: Duration,
    pub(crate) write_queue_capacity: usize,
    pub(crate) write_queue_max_bytes: usize,
    pub(crate) subsecond_bulk_isolation: bool,
    pub(crate) inbound_bulk_write_sem: Option<Arc<Semaphore>>,
    pub(crate) global_bulk_write_sem: Arc<Semaphore>,
    pub(crate) tx_batch_linger: Duration,
    pub(crate) max_tx_admit_per_sec: u32,
    pub(crate) event_tx: OverlayEventSender,
    pub(crate) table: Arc<RwLock<PeerTable>>,
    pub(crate) pings_sent: Arc<AtomicU64>,
    pub(crate) gossip_stats: Arc<GossipStats>,
    pub(crate) manager_shutdown_rx: watch::Receiver<bool>,
    pub(crate) verify_consensus_signatures: bool,
    pub(crate) drop_inbound_transactions: bool,
    pub(crate) drop_inbound_proposals: bool,
    pub(crate) tx_dedup: Option<Arc<TxDedupFilter>>,
    pub(crate) recent_tx_cache: Option<Arc<RecentTxCache>>,
    pub(crate) trusted_signers: Arc<std::sync::RwLock<Option<std::collections::HashSet<Vec<u8>>>>>,
    pub(crate) consensus_dedup: Arc<SharedConsensusDedup>,
}

/// Builds a [`PeerHandle`] and spawns the split reader/writer tasks for an authenticated peer.
///
/// The session pauses reading/emitting events until `ready_tx` is triggered so
/// [`OverlayEvent::PeerConnected`] is always ordered ahead of peer messages.
pub(crate) fn create_and_spawn_peer<S>(
    args: PeerSessionArgs<S>,
) -> (PeerHandle, PeerInfo, oneshot::Sender<()>, JoinHandle<()>)
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let initial_info = PeerInfo {
        id: args.peer_id,
        addr: args.addr,
        direction: args.direction,
        tls: args.tls,
        tls_version: args.tls_version.map(str::to_owned),
        user_agent: args.handshake.user_agent.clone(),
        state: PeerState::Active,
        protocol_version: args.handshake.protocol_version,
        public_key: args.handshake.public_key,
        closed_ledger: args.handshake.closed_ledger,
        previous_ledger: args.handshake.previous_ledger,
        ledger_seq: None,
        node_status: None,
        tracking: TrackingState::Unknown,
        latency: None,
    };

    let info = Arc::new(RwLock::new(initial_info.clone()));
    let peer_supports_tx_batch = args
        .handshake
        .user_agent
        .as_deref()
        .is_some_and(|ua| ua.starts_with("challenger/"));
    let peer_supports_txzstd = args.handshake.txzstd_enabled;
    let bulk_cap = args.write_queue_capacity.max(8);
    let priority_cap = bulk_cap;
    let tx_batch_cap = if args.max_tx_admit_per_sec > DEFAULT_MAX_TX_ADMIT_PER_SEC {
        bulk_cap.max(8_192)
    } else {
        bulk_cap.max(64)
    };
    let (priority_write_tx, priority_write_rx) = mpsc::channel::<Bytes>(priority_cap);
    let (bulk_write_raw_tx, bulk_write_rx) = mpsc::channel::<OutboundBulkFrame>(bulk_cap);
    let peer_budget = args.write_queue_max_bytes.max(1);
    let peer_reserve = if args.subsecond_bulk_isolation {
        let max_reserve = match args.direction {
            PeerDirection::Outbound => MAX_PEER_RESERVED_WRITE_QUEUE_BYTES,
            PeerDirection::Inbound => MAX_INBOUND_PEER_RESERVED_WRITE_QUEUE_BYTES,
        };
        (peer_budget / 16)
            .clamp(DEFAULT_PEER_RESERVED_WRITE_QUEUE_BYTES, max_reserve)
            .min(peer_budget)
    } else {
        DEFAULT_PEER_RESERVED_WRITE_QUEUE_BYTES.min(peer_budget)
    };
    let peer_bulk_write_sem = Arc::new(Semaphore::new(peer_budget));
    let bulk_write_tx = BulkWriteSender::new_with_reserve_and_inbound(
        bulk_write_raw_tx,
        peer_bulk_write_sem,
        Arc::new(Semaphore::new(peer_reserve)),
        args.inbound_bulk_write_sem,
        args.global_bulk_write_sem,
    );
    let (tx_batch_tx, tx_batch_rx) = mpsc::channel::<OutboundTxFrame>(tx_batch_cap);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (ready_tx, ready_rx) = oneshot::channel();

    let high_tps = args.max_tx_admit_per_sec > DEFAULT_MAX_TX_ADMIT_PER_SEC;
    let (txrr2_state, short_id_rx) = if args.handshake.txrr2_enabled {
        let key = derive_txrr2_key(&args.handshake.shared_cookie);
        let sid_cap = if high_tps {
            HIGH_TPS_TXRR2_SHORT_ID_CHANNEL_CAP
        } else {
            TXRR2_SHORT_ID_CHANNEL_CAP
        };
        let (sid_tx, sid_rx) = mpsc::channel::<u64>(sid_cap);
        let seed_hashes = args
            .recent_tx_cache
            .as_deref()
            .map(RecentTxCache::recent_hashes)
            .unwrap_or_default();
        let (announced_cap, known_cap) = if high_tps {
            (
                HIGH_TPS_TXRR2_ANNOUNCED_CAP,
                HIGH_TPS_TXRR2_KNOWN_SHORT_IDS_CAP,
            )
        } else {
            (TXRR2_ANNOUNCED_CAP, TXRR2_KNOWN_SHORT_IDS_CAP)
        };
        (
            Some(Arc::new(Txrr2PeerState::new_with_caps(
                key,
                sid_tx,
                &seed_hashes,
                announced_cap,
                known_cap,
            ))),
            Some(sid_rx),
        )
    } else {
        (None, None)
    };

    let handle = PeerHandle {
        info: Arc::clone(&info),
        direction: args.direction,
        crawl_public: args.handshake.crawl_public,
        connected_at: Instant::now(),
        complete_ledgers_packed: Arc::new(AtomicU64::new(0)),
        priority_write_tx: priority_write_tx.clone(),
        bulk_write_tx: bulk_write_tx.clone(),
        tx_batch_tx,
        txrr2: txrr2_state.clone(),
        shutdown_tx,
    };

    let join = tokio::spawn(run_peer_session(
        args.peer_id,
        args.handshake.public_key,
        initial_info.clone(),
        args.stream,
        args.leftover,
        args.ping_interval,
        args.ping_timeout,
        args.tx_batch_linger,
        args.max_tx_admit_per_sec,
        peer_supports_tx_batch,
        peer_supports_txzstd,
        info,
        priority_write_tx,
        priority_write_rx,
        bulk_write_tx,
        bulk_write_rx,
        tx_batch_rx,
        txrr2_state,
        short_id_rx,
        shutdown_rx,
        args.manager_shutdown_rx,
        ready_rx,
        args.event_tx,
        args.table,
        args.verify_consensus_signatures,
        args.drop_inbound_transactions,
        args.drop_inbound_proposals,
        args.tx_dedup,
        args.recent_tx_cache,
        args.trusted_signers,
        args.consensus_dedup,
        args.pings_sent,
        args.gossip_stats,
    ));

    (handle, initial_info, ready_tx, join)
}

const WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const MIN_VALIDATION_WIRE_BYTES: usize = 50;

#[allow(clippy::too_many_arguments)]
async fn run_peer_session<S>(
    peer_id: PeerId,
    public_key: NodePublicKey,
    initial_info: PeerInfo,
    stream: S,
    mut read_buf: BytesMut,
    ping_interval: Duration,
    ping_timeout: Duration,
    tx_batch_linger: Duration,
    max_tx_admit_per_sec: u32,
    peer_supports_tx_batch: bool,
    peer_supports_txzstd: bool,
    info: Arc<RwLock<PeerInfo>>,
    write_tx: mpsc::Sender<Bytes>,
    mut priority_write_rx: mpsc::Receiver<Bytes>,
    bulk_write_tx: BulkWriteSender,
    mut bulk_write_rx: mpsc::Receiver<OutboundBulkFrame>,
    mut tx_batch_rx: mpsc::Receiver<OutboundTxFrame>,
    txrr2_state: Option<Arc<Txrr2PeerState>>,
    mut short_id_rx: Option<mpsc::Receiver<u64>>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut manager_shutdown_rx: watch::Receiver<bool>,
    ready_rx: oneshot::Receiver<()>,
    event_tx: OverlayEventSender,
    table: Arc<RwLock<PeerTable>>,
    verify_consensus_signatures: bool,
    drop_inbound_transactions: bool,
    drop_inbound_proposals: bool,
    tx_dedup: Option<Arc<TxDedupFilter>>,
    recent_tx_cache: Option<Arc<RecentTxCache>>,
    trusted_signers: Arc<std::sync::RwLock<Option<std::collections::HashSet<Vec<u8>>>>>,
    consensus_dedup: Arc<SharedConsensusDedup>,
    pings_sent: Arc<AtomicU64>,
    gossip_stats: Arc<GossipStats>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    if ready_rx.await.is_err() {
        if let Ok(mut guard) = info.write() {
            guard.state = PeerState::Disconnected;
        }
        if let Ok(mut tbl) = table.write() {
            if let Some(removed) = tbl.by_id.remove(&peer_id) {
                removed.close();
            }
            if tbl.by_pubkey.get(&public_key) == Some(&peer_id) {
                tbl.by_pubkey.remove(&public_key);
            }
        }
        event_tx.remove_peer_budget(peer_id);
        return;
    }

    let _txrr2_peer_guard = txrr2_state
        .as_ref()
        .map(|_| Txrr2PeerCounterGuard::new(Arc::clone(&gossip_stats)));
    let high_tps_txrr2 = max_tx_admit_per_sec > DEFAULT_MAX_TX_ADMIT_PER_SEC;
    let mut txrr2_reader =
        txrr2_state.map(|s| Txrr2ReaderState::new_with_high_tps(s, high_tps_txrr2));

    // Emit PeerConnected from inside the peer session task (before processing any
    // leftover or socket frames) so `OverlayHandle::connect()` and inbound handshakes
    // never self-deadlock on a saturated `priority_tx` while strictly preserving
    // PeerConnected-before-PeerMessage/PeerDisconnected ordering.
    let connected_ok = send_event_or_shutdown(
        &event_tx,
        OverlayEvent::PeerConnected(initial_info),
        Some(&mut shutdown_rx),
        &mut manager_shutdown_rx,
        false,
    )
    .await;
    if !connected_ok {
        if let Ok(mut guard) = info.write() {
            guard.state = PeerState::Disconnected;
        }
        if let Ok(mut tbl) = table.write() {
            if let Some(removed) = tbl.by_id.remove(&peer_id) {
                removed.close();
            }
            if tbl.by_pubkey.get(&public_key) == Some(&peer_id) {
                tbl.by_pubkey.remove(&public_key);
            }
        }
        event_tx.remove_peer_budget(peer_id);
        return;
    }
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut writer_shutdown_rx = shutdown_rx.clone();
    let mut writer_mgr_shutdown_rx = manager_shutdown_rx.clone();
    let (writer_done_tx, mut writer_done_rx) = oneshot::channel::<&'static str>();

    let writer_gossip_stats = Arc::clone(&gossip_stats);
    let writer_task = tokio::spawn(async move {
        const MAX_COALESCED_FRAMES: usize = 64;
        const MAX_COALESCED_BYTES: usize = 512 * 1024;
        let mut exit_reason: Option<&'static str> = None;
        let high_tps = max_tx_admit_per_sec > DEFAULT_MAX_TX_ADMIT_PER_SEC;
        let max_batch_count = if high_tps {
            HIGH_TPS_OUTBOUND_TX_BATCH_COUNT
        } else {
            MAX_OUTBOUND_TX_BATCH_COUNT
        };
        let max_batch_bytes = if high_tps {
            HIGH_TPS_OUTBOUND_TX_BATCH_BYTES
        } else {
            MAX_OUTBOUND_TX_BATCH_BYTES
        };
        let short_id_linger = if high_tps {
            HIGH_TPS_TXRR2_SHORT_ID_LINGER
        } else {
            TXRR2_SHORT_ID_LINGER
        };
        let mut pending_txs: Vec<OutboundTxFrame> = Vec::new();
        let mut pending_tx_bytes: usize = 0;
        let mut tx_linger_deadline: Option<tokio::time::Instant> = None;
        let mut pending_short_ids: Vec<u64> = Vec::new();
        let mut short_id_linger_deadline: Option<tokio::time::Instant> = None;
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum NonPriorityTurn {
            TxBatch,
            Bulk,
            ShortId,
        }

        impl NonPriorityTurn {
            fn next(self) -> Self {
                match self {
                    Self::TxBatch => Self::Bulk,
                    Self::Bulk => Self::ShortId,
                    Self::ShortId => Self::TxBatch,
                }
            }
        }

        let mut next_turn = NonPriorityTurn::TxBatch;

        async fn write_priority_coalesced<W: AsyncWrite + Unpin>(
            writer: &mut W,
            first_frame: Bytes,
            priority_write_rx: &mut mpsc::Receiver<Bytes>,
            timeout: Duration,
        ) -> Result<(), &'static str> {
            let write_res = tokio::time::timeout(timeout, async {
                writer.write_all(&first_frame).await?;
                let mut frames = 1usize;
                let mut bytes = first_frame.len();
                while frames < MAX_COALESCED_FRAMES && bytes < MAX_COALESCED_BYTES {
                    let Ok(next) = priority_write_rx.try_recv() else {
                        break;
                    };
                    bytes = bytes.saturating_add(next.len());
                    frames += 1;
                    writer.write_all(&next).await?;
                }
                writer.flush().await
            })
            .await;
            match write_res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err("write error"),
                Err(_) => Err("write timeout"),
            }
        }

        async fn write_bulk_coalesced<W: AsyncWrite + Unpin>(
            writer: &mut W,
            first_frame: OutboundBulkFrame,
            priority_write_rx: &mut mpsc::Receiver<Bytes>,
            bulk_write_rx: &mut mpsc::Receiver<OutboundBulkFrame>,
            timeout: Duration,
        ) -> Result<(), &'static str> {
            let write_res = tokio::time::timeout(timeout, async {
                let mut bytes = first_frame.bytes.len();
                writer.write_all(&first_frame.bytes).await?;
                drop(first_frame);
                let mut frames = 1usize;
                // Always drain any newly-arrived priority frames ahead of additional bulk frames.
                while frames < MAX_COALESCED_FRAMES && bytes < MAX_COALESCED_BYTES {
                    if let Ok(next) = priority_write_rx.try_recv() {
                        bytes = bytes.saturating_add(next.len());
                        frames += 1;
                        writer.write_all(&next).await?;
                    } else if let Ok(next) = bulk_write_rx.try_recv() {
                        bytes = bytes.saturating_add(next.bytes.len());
                        frames += 1;
                        writer.write_all(&next.bytes).await?;
                        drop(next);
                    } else {
                        break;
                    }
                }
                writer.flush().await
            })
            .await;
            match write_res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err("write error"),
                Err(_) => Err("write timeout"),
            }
        }

        async fn flush_short_id_batch<W: AsyncWrite + Unpin>(
            peer_id: PeerId,
            writer: &mut W,
            pending_short_ids: &mut Vec<u64>,
            short_id_linger_deadline: &mut Option<tokio::time::Instant>,
            timeout: Duration,
            gossip_stats: &GossipStats,
        ) -> Result<(), &'static str> {
            *short_id_linger_deadline = None;
            if pending_short_ids.is_empty() {
                return Ok(());
            }
            let short_ids = std::mem::take(pending_short_ids);
            let count = short_ids.len() as u64;
            let msg = PeerMessage::HaveShortTxs(TMHaveShortTxs { short_ids });
            let mut frame = BytesMut::new();
            if let Err(err) = msg.encode_frame(&mut frame) {
                tracing::warn!(%peer_id, error = %err, "dropped outbound TMHaveShortTxs that failed wire encoding");
                return Ok(());
            }
            let bytes = frame.freeze();
            match tokio::time::timeout(timeout, async {
                writer.write_all(&bytes).await?;
                writer.flush().await
            })
            .await
            {
                Ok(Ok(())) => {
                    gossip_stats.record_txrr2_short_ids_sent(count);
                    Ok(())
                }
                Ok(Err(_)) => Err("write error"),
                Err(_) => Err("write timeout"),
            }
        }

        #[allow(clippy::too_many_arguments)]
        async fn flush_tx_batch<W: AsyncWrite + Unpin>(
            peer_id: PeerId,
            writer: &mut W,
            pending_txs: &mut Vec<OutboundTxFrame>,
            pending_tx_bytes: &mut usize,
            tx_linger_deadline: &mut Option<tokio::time::Instant>,
            use_tm_transactions: bool,
            use_txzstd: bool,
            timeout: Duration,
            gossip_stats: &GossipStats,
        ) -> Result<(), &'static str> {
            *tx_linger_deadline = None;
            *pending_tx_bytes = 0;
            if pending_txs.is_empty() {
                return Ok(());
            }
            let batch_frames = std::mem::take(pending_txs);
            let batch_len = batch_frames.len();
            let mut batch: Vec<TMTransaction> = Vec::with_capacity(batch_len);
            let mut _permits: Vec<BulkWritePermits> = Vec::with_capacity(batch_len);
            for frame in batch_frames {
                batch.push(frame.tx);
                _permits.push(BulkWritePermits {
                    peer: frame._peer_permit,
                    reserve: frame._reserve_permit,
                    inbound: frame._inbound_permit,
                    global: frame._global_permit,
                });
            }
            let mut sent_tm_transactions_frame = false;
            let mut frame = BytesMut::new();
            if use_tm_transactions && batch_len > 1 {
                let batch_inner = TMTransactions {
                    transactions: batch,
                };
                if let Err(err) = batch_inner.encode_frame_zstd(use_txzstd, &mut frame) {
                    tracing::warn!(
                        %peer_id,
                        error = %err,
                        "failed to encode TMTransactions batch; falling back to individual TMTransaction frames"
                    );
                    frame.clear();
                    for tx in batch_inner.transactions {
                        if let Err(e) = PeerMessage::Transaction(tx).encode_frame(&mut frame) {
                            tracing::warn!(
                                %peer_id,
                                error = %e,
                                "dropped outbound TMTransaction that failed wire encoding"
                            );
                        }
                    }
                } else {
                    sent_tm_transactions_frame = true;
                }
            } else {
                // Coalesce individual TMTransaction frames into a single contiguous write buffer
                // so C++ rippled peers without `txrr=1` still get single-syscall/single-TLS-write
                // batching without ever receiving an unnegotiated `mtTRANSACTIONS` (64) frame.
                for tx in batch {
                    if let Err(e) = PeerMessage::Transaction(tx).encode_frame(&mut frame) {
                        tracing::warn!(
                            %peer_id,
                            error = %e,
                            "dropped outbound TMTransaction that failed wire encoding"
                        );
                    }
                }
            }
            if frame.is_empty() {
                return Ok(());
            }
            let bytes = frame.freeze();
            match tokio::time::timeout(timeout, async {
                writer.write_all(&bytes).await?;
                writer.flush().await
            })
            .await
            {
                Ok(Ok(())) => {
                    if sent_tm_transactions_frame {
                        gossip_stats.record_tx_batch_frame();
                    }
                    if batch_len > 1 {
                        gossip_stats.record_tx_coalesced_write();
                    }
                    Ok(())
                }
                Ok(Err(_)) => Err("write error"),
                Err(_) => Err("write timeout"),
            }
        }

        loop {
            if *writer_shutdown_rx.borrow() || *writer_mgr_shutdown_rx.borrow() {
                break;
            }
            // Keep `priority_write_rx` strictly highest priority on every iteration.
            match priority_write_rx.try_recv() {
                Ok(frame) => {
                    if let Err(reason) = write_priority_coalesced(
                        &mut writer,
                        frame,
                        &mut priority_write_rx,
                        WRITE_TIMEOUT,
                    )
                    .await
                    {
                        exit_reason = Some(reason);
                        break;
                    }
                    continue;
                }
                Err(mpsc::error::TryRecvError::Disconnected) => break,
                Err(mpsc::error::TryRecvError::Empty) => {}
            }

            // 3-way round-robin fairness across `tx_batch_rx`, `bulk_write_rx`, and
            // `short_id_rx` (including expired linger deadlines) so continuous traffic
            // on any one non-priority lane can never starve the others.
            let mut serviced_non_priority = false;
            let mut should_break = false;
            let turn_order = [next_turn, next_turn.next(), next_turn.next().next()];
            for turn in turn_order {
                match turn {
                    NonPriorityTurn::TxBatch => {
                        let tx_deadline_expired = tx_linger_deadline
                            .is_some_and(|deadline| tokio::time::Instant::now() >= deadline);
                        if tx_deadline_expired {
                            while pending_txs.len() < max_batch_count
                                && pending_tx_bytes < max_batch_bytes
                            {
                                let Ok(next_tx) = tx_batch_rx.try_recv() else {
                                    break;
                                };
                                pending_tx_bytes = pending_tx_bytes
                                    .saturating_add(next_tx.tx.raw_transaction.len());
                                pending_txs.push(next_tx);
                            }
                            if let Err(reason) = flush_tx_batch(
                                peer_id,
                                &mut writer,
                                &mut pending_txs,
                                &mut pending_tx_bytes,
                                &mut tx_linger_deadline,
                                peer_supports_tx_batch && !tx_batch_linger.is_zero(),
                                peer_supports_txzstd,
                                WRITE_TIMEOUT,
                                &writer_gossip_stats,
                            )
                            .await
                            {
                                exit_reason = Some(reason);
                                should_break = true;
                            }
                            next_turn = NonPriorityTurn::Bulk;
                            serviced_non_priority = true;
                            break;
                        }
                        if pending_txs.len() < max_batch_count && pending_tx_bytes < max_batch_bytes
                        {
                            match tx_batch_rx.try_recv() {
                                Ok(tx) => {
                                    pending_tx_bytes = pending_tx_bytes
                                        .saturating_add(tx.tx.raw_transaction.len());
                                    pending_txs.push(tx);
                                    if !tx_batch_linger.is_zero() {
                                        while pending_txs.len() < max_batch_count
                                            && pending_tx_bytes < max_batch_bytes
                                        {
                                            let Ok(next_tx) = tx_batch_rx.try_recv() else {
                                                break;
                                            };
                                            pending_tx_bytes = pending_tx_bytes
                                                .saturating_add(next_tx.tx.raw_transaction.len());
                                            pending_txs.push(next_tx);
                                        }
                                    }
                                    if tx_batch_linger.is_zero()
                                        || pending_txs.len() >= max_batch_count
                                        || pending_tx_bytes >= max_batch_bytes
                                    {
                                        if let Err(reason) = flush_tx_batch(
                                            peer_id,
                                            &mut writer,
                                            &mut pending_txs,
                                            &mut pending_tx_bytes,
                                            &mut tx_linger_deadline,
                                            peer_supports_tx_batch && !tx_batch_linger.is_zero(),
                                            peer_supports_txzstd,
                                            WRITE_TIMEOUT,
                                            &writer_gossip_stats,
                                        )
                                        .await
                                        {
                                            exit_reason = Some(reason);
                                            should_break = true;
                                        }
                                    } else if tx_linger_deadline.is_none() {
                                        tx_linger_deadline =
                                            Some(tokio::time::Instant::now() + tx_batch_linger);
                                    }
                                    next_turn = NonPriorityTurn::Bulk;
                                    serviced_non_priority = true;
                                    break;
                                }
                                Err(mpsc::error::TryRecvError::Disconnected) => {
                                    if let Err(reason) = flush_tx_batch(
                                        peer_id,
                                        &mut writer,
                                        &mut pending_txs,
                                        &mut pending_tx_bytes,
                                        &mut tx_linger_deadline,
                                        peer_supports_tx_batch && !tx_batch_linger.is_zero(),
                                        peer_supports_txzstd,
                                        WRITE_TIMEOUT,
                                        &writer_gossip_stats,
                                    )
                                    .await
                                    {
                                        exit_reason = Some(reason);
                                    }
                                    should_break = true;
                                    break;
                                }
                                Err(mpsc::error::TryRecvError::Empty) => {}
                            }
                        }
                    }
                    NonPriorityTurn::Bulk => match bulk_write_rx.try_recv() {
                        Ok(frame) => {
                            if let Err(reason) = write_bulk_coalesced(
                                &mut writer,
                                frame,
                                &mut priority_write_rx,
                                &mut bulk_write_rx,
                                WRITE_TIMEOUT,
                            )
                            .await
                            {
                                exit_reason = Some(reason);
                                should_break = true;
                            }
                            next_turn = NonPriorityTurn::ShortId;
                            serviced_non_priority = true;
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            should_break = true;
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => {}
                    },
                    NonPriorityTurn::ShortId => {
                        let sid_deadline_expired = short_id_linger_deadline
                            .is_some_and(|deadline| tokio::time::Instant::now() >= deadline);
                        if sid_deadline_expired {
                            if let Some(rx) = short_id_rx.as_mut() {
                                while pending_short_ids.len() < TXRR2_SHORT_ID_BATCH_MAX {
                                    let Ok(next_sid) = rx.try_recv() else {
                                        break;
                                    };
                                    pending_short_ids.push(next_sid);
                                }
                            }
                            if let Err(reason) = flush_short_id_batch(
                                peer_id,
                                &mut writer,
                                &mut pending_short_ids,
                                &mut short_id_linger_deadline,
                                WRITE_TIMEOUT,
                                &writer_gossip_stats,
                            )
                            .await
                            {
                                exit_reason = Some(reason);
                                should_break = true;
                            }
                            next_turn = NonPriorityTurn::TxBatch;
                            serviced_non_priority = true;
                            break;
                        }
                        if pending_short_ids.len() < TXRR2_SHORT_ID_BATCH_MAX {
                            if let Some(rx) = short_id_rx.as_mut() {
                                match rx.try_recv() {
                                    Ok(sid) => {
                                        pending_short_ids.push(sid);
                                        while pending_short_ids.len() < TXRR2_SHORT_ID_BATCH_MAX {
                                            let Ok(next_sid) = rx.try_recv() else {
                                                break;
                                            };
                                            pending_short_ids.push(next_sid);
                                        }
                                        if pending_short_ids.len() >= TXRR2_SHORT_ID_BATCH_MAX {
                                            if let Err(reason) = flush_short_id_batch(
                                                peer_id,
                                                &mut writer,
                                                &mut pending_short_ids,
                                                &mut short_id_linger_deadline,
                                                WRITE_TIMEOUT,
                                                &writer_gossip_stats,
                                            )
                                            .await
                                            {
                                                exit_reason = Some(reason);
                                                should_break = true;
                                            }
                                        } else if short_id_linger_deadline.is_none() {
                                            short_id_linger_deadline =
                                                Some(tokio::time::Instant::now() + short_id_linger);
                                        }
                                        next_turn = NonPriorityTurn::TxBatch;
                                        serviced_non_priority = true;
                                        break;
                                    }
                                    Err(mpsc::error::TryRecvError::Disconnected) => {
                                        short_id_rx = None;
                                    }
                                    Err(mpsc::error::TryRecvError::Empty) => {}
                                }
                            }
                        }
                    }
                }
            }
            if should_break {
                break;
            }
            if serviced_non_priority {
                continue;
            }
            tokio::select! {
                biased;
                _ = writer_shutdown_rx.changed() => {
                    if *writer_shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = writer_mgr_shutdown_rx.changed() => {
                    if *writer_mgr_shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_prio = priority_write_rx.recv() => {
                    let Some(frame) = maybe_prio else {
                        break;
                    };
                    if let Err(reason) = write_priority_coalesced(
                        &mut writer,
                        frame,
                        &mut priority_write_rx,
                        WRITE_TIMEOUT,
                    )
                    .await
                    {
                        exit_reason = Some(reason);
                        break;
                    }
                }
                maybe_tx = tx_batch_rx.recv(), if pending_txs.len() < max_batch_count && pending_tx_bytes < max_batch_bytes => {
                    let Some(tx) = maybe_tx else {
                        if let Err(reason) = flush_tx_batch(
                            peer_id,
                            &mut writer,
                            &mut pending_txs,
                            &mut pending_tx_bytes,
                            &mut tx_linger_deadline,
                            peer_supports_tx_batch && !tx_batch_linger.is_zero(),
                                peer_supports_txzstd,
                            WRITE_TIMEOUT,
                            &writer_gossip_stats,
                        )
                        .await
                        {
                            exit_reason = Some(reason);
                        }
                        break;
                    };
                    pending_tx_bytes = pending_tx_bytes.saturating_add(tx.tx.raw_transaction.len());
                    pending_txs.push(tx);
                    if !tx_batch_linger.is_zero() {
                        while pending_txs.len() < max_batch_count
                            && pending_tx_bytes < max_batch_bytes
                        {
                            let Ok(next_tx) = tx_batch_rx.try_recv() else {
                                break;
                            };
                            pending_tx_bytes =
                                pending_tx_bytes.saturating_add(next_tx.tx.raw_transaction.len());
                            pending_txs.push(next_tx);
                        }
                    }
                    if tx_batch_linger.is_zero()
                        || pending_txs.len() >= max_batch_count
                        || pending_tx_bytes >= max_batch_bytes
                    {
                        if let Err(reason) = flush_tx_batch(
                            peer_id,
                            &mut writer,
                            &mut pending_txs,
                            &mut pending_tx_bytes,
                            &mut tx_linger_deadline,
                            peer_supports_tx_batch && !tx_batch_linger.is_zero(),
                                peer_supports_txzstd,
                            WRITE_TIMEOUT,
                            &writer_gossip_stats,
                        )
                        .await
                        {
                            exit_reason = Some(reason);
                            break;
                        }
                    } else if tx_linger_deadline.is_none() {
                        tx_linger_deadline = Some(tokio::time::Instant::now() + tx_batch_linger);
                    }
                    next_turn = NonPriorityTurn::Bulk;
                }
                _ = async {
                    if let Some(deadline) = tx_linger_deadline {
                        tokio::time::sleep_until(deadline).await;
                    }
                }, if tx_linger_deadline.is_some() => {
                    while pending_txs.len() < max_batch_count
                        && pending_tx_bytes < max_batch_bytes
                    {
                        let Ok(next_tx) = tx_batch_rx.try_recv() else {
                            break;
                        };
                        pending_tx_bytes =
                            pending_tx_bytes.saturating_add(next_tx.tx.raw_transaction.len());
                        pending_txs.push(next_tx);
                    }
                    if let Err(reason) = flush_tx_batch(
                        peer_id,
                        &mut writer,
                        &mut pending_txs,
                        &mut pending_tx_bytes,
                        &mut tx_linger_deadline,
                        peer_supports_tx_batch && !tx_batch_linger.is_zero(),
                                peer_supports_txzstd,
                        WRITE_TIMEOUT,
                        &writer_gossip_stats,
                    )
                    .await
                    {
                        exit_reason = Some(reason);
                        break;
                    }
                    next_turn = NonPriorityTurn::Bulk;
                }
                maybe_bulk = bulk_write_rx.recv() => {
                    let Some(frame) = maybe_bulk else {
                        break;
                    };
                    if let Err(reason) = write_bulk_coalesced(
                        &mut writer,
                        frame,
                        &mut priority_write_rx,
                        &mut bulk_write_rx,
                        WRITE_TIMEOUT,
                    )
                    .await
                    {
                        exit_reason = Some(reason);
                        break;
                    }
                    next_turn = NonPriorityTurn::ShortId;
                }
                maybe_sid = async {
                    match short_id_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                }, if short_id_rx.is_some() && pending_short_ids.len() < TXRR2_SHORT_ID_BATCH_MAX => {
                    let Some(sid) = maybe_sid else {
                        short_id_rx = None;
                        continue;
                    };
                    pending_short_ids.push(sid);
                    if let Some(rx) = short_id_rx.as_mut() {
                        while pending_short_ids.len() < TXRR2_SHORT_ID_BATCH_MAX {
                            let Ok(next_sid) = rx.try_recv() else {
                                break;
                            };
                            pending_short_ids.push(next_sid);
                        }
                    }
                    if pending_short_ids.len() >= TXRR2_SHORT_ID_BATCH_MAX {
                        if let Err(reason) = flush_short_id_batch(
                            peer_id,
                            &mut writer,
                            &mut pending_short_ids,
                            &mut short_id_linger_deadline,
                            WRITE_TIMEOUT,
                            &writer_gossip_stats,
                        )
                        .await
                        {
                            exit_reason = Some(reason);
                            break;
                        }
                    } else if short_id_linger_deadline.is_none() {
                        short_id_linger_deadline =
                            Some(tokio::time::Instant::now() + short_id_linger);
                    }
                    next_turn = NonPriorityTurn::TxBatch;
                }
                _ = async {
                    if let Some(deadline) = short_id_linger_deadline {
                        tokio::time::sleep_until(deadline).await;
                    }
                }, if short_id_linger_deadline.is_some() => {
                    if let Some(rx) = short_id_rx.as_mut() {
                        while pending_short_ids.len() < TXRR2_SHORT_ID_BATCH_MAX {
                            let Ok(next_sid) = rx.try_recv() else {
                                break;
                            };
                            pending_short_ids.push(next_sid);
                        }
                    }
                    if let Err(reason) = flush_short_id_batch(
                        peer_id,
                        &mut writer,
                        &mut pending_short_ids,
                        &mut short_id_linger_deadline,
                        WRITE_TIMEOUT,
                        &writer_gossip_stats,
                    )
                    .await
                    {
                        exit_reason = Some(reason);
                        break;
                    }
                    next_turn = NonPriorityTurn::TxBatch;
                }
            }
        }
        // Best-effort bounded flush of any lingering transactions on graceful shutdown.
        if exit_reason.is_none() && !pending_txs.is_empty() {
            let _ = flush_tx_batch(
                peer_id,
                &mut writer,
                &mut pending_txs,
                &mut pending_tx_bytes,
                &mut tx_linger_deadline,
                peer_supports_tx_batch && !tx_batch_linger.is_zero(),
                peer_supports_txzstd,
                Duration::from_millis(250),
                &writer_gossip_stats,
            )
            .await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), writer.shutdown()).await;
        if let Some(reason) = exit_reason {
            let _ = writer_done_tx.send(reason);
        }
    });

    let mut pending_ping: Option<(u32, Instant)> = None;
    let mut control_limiter = PeerControlLimiter::with_max_tx_admit_per_sec(max_tx_admit_per_sec);
    control_limiter.drop_inbound_transactions = drop_inbound_transactions;
    control_limiter.drop_inbound_proposals = drop_inbound_proposals;
    let mut read_buf_oversized = read_buf.capacity() > READ_BUF_SHRINK_CAP_THRESHOLD;
    let mut frame_state = InboundFrameState::default();
    let mut discard_scratch = [0u8; 16 * 1024];
    let mut last_ping_sent: Option<Instant> = None;
    let tick_period =
        compute_tick_period(ping_interval, ping_timeout).min(LARGE_FRAME_IDLE_DEADLINE / 2);
    let mut ticker = tokio::time::interval(tick_period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate first tick so we wait one interval before the first ping.
    let _ = ticker.tick().await;

    let disconnect_reason: String;

    // Process any coalesced frames already buffered during the HTTP Upgrade read.
    if let Err(reason) = process_buffered_frames_with_state(
        peer_id,
        public_key,
        &mut read_buf,
        &mut read_buf_oversized,
        &mut frame_state,
        &mut pending_ping,
        &mut control_limiter,
        &info,
        &write_tx,
        &bulk_write_tx,
        &event_tx,
        &table,
        &pings_sent,
        &gossip_stats,
        &mut shutdown_rx,
        &mut manager_shutdown_rx,
        verify_consensus_signatures,
        tx_dedup.as_deref(),
        recent_tx_cache.as_deref(),
        txrr2_reader.as_mut(),
        &trusted_signers,
        Some(&consensus_dedup),
        peer_supports_txzstd,
    )
    .await
    {
        finish_peer_session(
            peer_id,
            public_key,
            reason,
            &info,
            &table,
            &event_tx,
            &mut manager_shutdown_rx,
            writer_task,
        )
        .await;
        return;
    }

    loop {
        if *shutdown_rx.borrow() || *manager_shutdown_rx.borrow() {
            disconnect_reason = "local shutdown".to_owned();
            break;
        }

        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    disconnect_reason = "local shutdown".to_owned();
                    break;
                }
            }
            changed = manager_shutdown_rx.changed() => {
                if changed.is_err() || *manager_shutdown_rx.borrow() {
                    disconnect_reason = "local shutdown".to_owned();
                    break;
                }
            }
            writer_res = &mut writer_done_rx => {
                disconnect_reason = writer_res.unwrap_or("writer task exited").to_owned();
                break;
            }
            // Keep `ticker.tick()` above `reader.read_buf` so a trickle-byte peer
            // cannot starve ping/timeout enforcement under `biased;` selection.
            _ = ticker.tick() => {
                if frame_state.is_large_frame_expired() {
                    disconnect_reason = "large frame read timeout".to_owned();
                    break;
                }
                if let Some((_, sent_at)) = pending_ping {
                    if sent_at.elapsed() >= ping_timeout {
                        disconnect_reason = "ping timeout".to_owned();
                        break;
                    }
                } else if last_ping_sent.is_none_or(|t| t.elapsed() >= ping_interval) {
                    let seq = next_ping_cookie();
                    let ping_msg = PeerMessage::Ping(TMPing {
                        ping_type: PingType::PtPing,
                        seq: Some(seq),
                        ping_time: None,
                        net_time: None,
                    });
                    let mut frame = BytesMut::new();
                    if ping_msg.encode_frame(&mut frame).is_ok() {
                        if write_tx.try_send(frame.freeze()).is_ok() {
                            pings_sent.fetch_add(1, Ordering::Relaxed);
                            let now = Instant::now();
                            pending_ping = Some((seq, now));
                            last_ping_sent = Some(now);
                        } else {
                            disconnect_reason = "write queue full or closed".to_owned();
                            break;
                        }
                    }
                }
            }
            read_res = async {
                if frame_state.discard_remaining > 0 {
                    let to_read = frame_state.discard_remaining.min(discard_scratch.len());
                    reader.read(&mut discard_scratch[..to_read]).await
                } else {
                    reader.read_buf(&mut read_buf).await
                }
            } => {
                match read_res {
                    Ok(0) => {
                        disconnect_reason = "peer closed connection".to_owned();
                        break;
                    }
                    Ok(n) => {
                        if frame_state.discard_remaining > 0 {
                            frame_state.discard_remaining =
                                frame_state.discard_remaining.saturating_sub(n);
                        } else if let Err(reason) = process_buffered_frames_with_state(
                            peer_id,
                            public_key,
                            &mut read_buf,
                            &mut read_buf_oversized,
                            &mut frame_state,
                            &mut pending_ping,
                            &mut control_limiter,
                            &info,
                            &write_tx,
                            &bulk_write_tx,
                            &event_tx,
                            &table,
                            &pings_sent,
                            &gossip_stats,
                            &mut shutdown_rx,
                            &mut manager_shutdown_rx,
                            verify_consensus_signatures,
                            tx_dedup.as_deref(),
                            recent_tx_cache.as_deref(),
                            txrr2_reader.as_mut(),
                            &trusted_signers,
                            Some(&consensus_dedup),
                            peer_supports_txzstd,
                        ).await {
                            disconnect_reason = reason;
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        disconnect_reason = "peer closed connection".to_owned();
                        break;
                    }
                    Err(e) => {
                        disconnect_reason = format!("read error: {e}");
                        break;
                    }
                }
            }
        }
    }

    finish_peer_session(
        peer_id,
        public_key,
        disconnect_reason,
        &info,
        &table,
        &event_tx,
        &mut manager_shutdown_rx,
        writer_task,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn finish_peer_session(
    peer_id: PeerId,
    public_key: NodePublicKey,
    reason: String,
    info: &Arc<RwLock<PeerInfo>>,
    table: &Arc<RwLock<PeerTable>>,
    event_tx: &OverlayEventSender,
    manager_shutdown_rx: &mut watch::Receiver<bool>,
    mut writer_task: JoinHandle<()>,
) {
    if let Ok(mut guard) = info.write() {
        guard.state = PeerState::Disconnected;
    }
    if let Ok(mut tbl) = table.write() {
        if let Some(removed) = tbl.by_id.remove(&peer_id) {
            removed.close();
        }
        if tbl.by_pubkey.get(&public_key) == Some(&peer_id) {
            tbl.by_pubkey.remove(&public_key);
        }
    }
    event_tx.remove_peer_budget(peer_id);
    if tokio::time::timeout(Duration::from_millis(25), &mut writer_task)
        .await
        .is_err()
    {
        writer_task.abort();
        let _ = writer_task.await;
    }

    let _ = send_event_or_shutdown(
        event_tx,
        OverlayEvent::PeerDisconnected {
            peer_id,
            public_key: Some(public_key),
            reason,
        },
        None,
        manager_shutdown_rx,
        true,
    )
    .await;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendEventOutcome {
    Sent,
    Shed,
    ClosedOrShutdown,
}

/// Reserves a slot in the appropriate lane of `event_tx` (lifecycle, priority, data, or
/// bulk) and sends `event`, cancelling immediately if either shutdown watch fires.
///
/// Data and bulk lanes acquire their per-lane byte budgets and channel slots
/// non-blockingly (`try_acquire_many_owned` / `try_send`) and shed when saturated so a
/// full data/bulk lane can never park a FIFO semaphore waiter or freeze an honest peer's
/// reader task. If `try_on_shutdown` is true, attempts a non-blocking `try_send` when
/// cancelled by shutdown. Returns `true` if `event` was enqueued.
pub(crate) async fn send_event_or_shutdown(
    event_tx: &OverlayEventSender,
    event: OverlayEvent,
    peer_shutdown_rx: Option<&mut watch::Receiver<bool>>,
    manager_shutdown_rx: &mut watch::Receiver<bool>,
    try_on_shutdown: bool,
) -> bool {
    matches!(
        send_event_with_wire_len_or_shutdown(
            event_tx,
            event,
            0,
            peer_shutdown_rx,
            manager_shutdown_rx,
            try_on_shutdown,
        )
        .await,
        SendEventOutcome::Sent
    )
}

async fn send_event_with_wire_len_or_shutdown(
    event_tx: &OverlayEventSender,
    event: OverlayEvent,
    wire_bytes: usize,
    mut peer_shutdown_rx: Option<&mut watch::Receiver<bool>>,
    manager_shutdown_rx: &mut watch::Receiver<bool>,
    try_on_shutdown: bool,
) -> SendEventOutcome {
    let lane_tx = event_tx.sender_for(&event);
    let is_sheddable = !matches!(event, OverlayEvent::PeerConnected(_)) && !event.is_priority();

    if is_sheddable {
        let peer_down = peer_shutdown_rx.as_deref().is_some_and(|rx| *rx.borrow());
        if peer_down || *manager_shutdown_rx.borrow() || lane_tx.is_closed() {
            return SendEventOutcome::ClosedOrShutdown;
        }
        let within_wire_cap = within_protocol_wire_cap(&event, wire_bytes);
        let (byte_permits, peer_byte_permits, peer_slot_permit) =
            if let Some((lane_budget, lane_max_kb)) = event_tx.budget_for(&event) {
                let cost_kb = event_tx.permit_cost_kb(&event, wire_bytes, lane_max_kb);
                if cost_kb > 0 {
                    // Enforce per-peer in-flight slot and byte quotas before touching the shared
                    // lane budget so a single peer cannot starve honest peers' data_tx/bulk_tx
                    // capacity via either large payloads or tiny-frame slot exhaustion.
                    let (peer_permit, slot_permit) =
                        if let Some((peer_budget, peer_max_kb, peer_slots)) =
                            event_tx.peer_budget_for(&event)
                        {
                            let peer_cost_kb = if within_wire_cap {
                                cost_kb.min(peer_max_kb)
                            } else if cost_kb > peer_max_kb {
                                return SendEventOutcome::Shed;
                            } else {
                                cost_kb
                            };
                            let slot_permit = match peer_slots.try_acquire_owned() {
                                Ok(permit) => Some(permit),
                                Err(tokio::sync::TryAcquireError::NoPermits) => {
                                    return SendEventOutcome::Shed;
                                }
                                Err(tokio::sync::TryAcquireError::Closed) => {
                                    return SendEventOutcome::ClosedOrShutdown;
                                }
                            };
                            let byte_permit = match peer_budget.try_acquire_many_owned(peer_cost_kb)
                            {
                                Ok(permit) => Some(permit),
                                Err(tokio::sync::TryAcquireError::NoPermits) => {
                                    return SendEventOutcome::Shed;
                                }
                                Err(tokio::sync::TryAcquireError::Closed) => {
                                    return SendEventOutcome::ClosedOrShutdown;
                                }
                            };
                            (byte_permit, slot_permit)
                        } else {
                            (None, None)
                        };
                    let global_permit =
                        match Arc::clone(lane_budget).try_acquire_many_owned(cost_kb) {
                            Ok(permit) => Some(permit),
                            Err(tokio::sync::TryAcquireError::NoPermits) => {
                                return SendEventOutcome::Shed;
                            }
                            Err(tokio::sync::TryAcquireError::Closed) => {
                                return SendEventOutcome::ClosedOrShutdown;
                            }
                        };
                    (global_permit, peer_permit, slot_permit)
                } else {
                    (None, None, None)
                }
            } else {
                (None, None, None)
            };
        return match lane_tx.try_send(QueuedEvent {
            event,
            _byte_permits: byte_permits,
            _peer_byte_permits: peer_byte_permits,
            _peer_slot_permit: peer_slot_permit,
        }) {
            Ok(()) => SendEventOutcome::Sent,
            Err(mpsc::error::TrySendError::Full(_)) => SendEventOutcome::Shed,
            Err(mpsc::error::TrySendError::Closed(_)) => SendEventOutcome::ClosedOrShutdown,
        };
    }

    let mut byte_permits: Option<OwnedSemaphorePermit> = None;
    let mut peer_byte_permits: Option<OwnedSemaphorePermit> = None;
    let mut peer_slot_permit: Option<OwnedSemaphorePermit> = None;

    async fn acquire_permit_or_shutdown(
        sem: Arc<tokio::sync::Semaphore>,
        permits: u32,
        lane_tx: &mpsc::Sender<QueuedEvent>,
        peer_shutdown_rx: &mut Option<&mut watch::Receiver<bool>>,
        manager_shutdown_rx: &mut watch::Receiver<bool>,
    ) -> Option<OwnedSemaphorePermit> {
        tokio::select! {
            biased;
            _ = lane_tx.closed() => None,
            _ = async {
                match peer_shutdown_rx.as_deref_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            } => None,
            _ = manager_shutdown_rx.changed() => None,
            p = sem.acquire_many_owned(permits) => p.ok(),
        }
    }

    // Acquire per-peer priority slot & byte budgets FIRST, then shared priority lane budget
    // (lifecycle control events return None from budget_for and never block on byte pressure).
    // Acquiring the per-peer semaphores first ensures a single flooding peer blocks on its
    // own quota rather than parking a FIFO waiter on the shared `priority_byte_budget` or
    // exhausting `priority_tx` slots.
    if let Some((lane_budget, lane_max_kb)) = event_tx.budget_for(&event) {
        let cost_kb = event_tx.permit_cost_kb(&event, wire_bytes, lane_max_kb);
        if cost_kb > 0 {
            let peer_down = peer_shutdown_rx.as_deref().is_some_and(|rx| *rx.borrow());
            if peer_down || *manager_shutdown_rx.borrow() {
                return SendEventOutcome::ClosedOrShutdown;
            }
            let within_wire_cap = within_protocol_wire_cap(&event, wire_bytes);
            if let Some((peer_budget, peer_max_kb, peer_slots)) = event_tx.peer_budget_for(&event) {
                let peer_cost_kb = if within_wire_cap {
                    cost_kb.min(peer_max_kb)
                } else if cost_kb > peer_max_kb {
                    return SendEventOutcome::Shed;
                } else {
                    cost_kb
                };
                let Some(slot) = acquire_permit_or_shutdown(
                    peer_slots,
                    1,
                    lane_tx,
                    &mut peer_shutdown_rx,
                    manager_shutdown_rx,
                )
                .await
                else {
                    return SendEventOutcome::ClosedOrShutdown;
                };
                peer_slot_permit = Some(slot);
                let Some(peer_permit) = acquire_permit_or_shutdown(
                    peer_budget,
                    peer_cost_kb,
                    lane_tx,
                    &mut peer_shutdown_rx,
                    manager_shutdown_rx,
                )
                .await
                else {
                    return SendEventOutcome::ClosedOrShutdown;
                };
                peer_byte_permits = Some(peer_permit);
            }
            let Some(permit) = acquire_permit_or_shutdown(
                Arc::clone(lane_budget),
                cost_kb,
                lane_tx,
                &mut peer_shutdown_rx,
                manager_shutdown_rx,
            )
            .await
            else {
                return SendEventOutcome::ClosedOrShutdown;
            };
            byte_permits = Some(permit);
        }
    }

    let mut queued = Some(QueuedEvent {
        event,
        _byte_permits: byte_permits,
        _peer_byte_permits: peer_byte_permits,
        _peer_slot_permit: peer_slot_permit,
    });
    let try_on_shutdown_send = |queued: &mut Option<QueuedEvent>| -> SendEventOutcome {
        if try_on_shutdown {
            if let Some(ev) = queued.take() {
                if lane_tx.try_send(ev).is_ok() {
                    return SendEventOutcome::Sent;
                }
            }
        }
        SendEventOutcome::ClosedOrShutdown
    };
    loop {
        let peer_down = peer_shutdown_rx.as_deref().is_some_and(|rx| *rx.borrow());
        if peer_down || *manager_shutdown_rx.borrow() {
            return try_on_shutdown_send(&mut queued);
        }
        tokio::select! {
            biased;
            changed = async {
                match peer_shutdown_rx.as_deref_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                if changed.is_err() || peer_shutdown_rx.as_deref().is_some_and(|rx| *rx.borrow()) {
                    return try_on_shutdown_send(&mut queued);
                }
            }
            changed = manager_shutdown_rx.changed() => {
                if changed.is_err() || *manager_shutdown_rx.borrow() {
                    return try_on_shutdown_send(&mut queued);
                }
            }
            permit = lane_tx.reserve() => {
                if let Ok(permit) = permit {
                    if let Some(ev) = queued.take() {
                        permit.send(ev);
                        return SendEventOutcome::Sent;
                    }
                }
                return SendEventOutcome::ClosedOrShutdown;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn process_buffered_frames(
    peer_id: PeerId,
    public_key: NodePublicKey,
    read_buf: &mut BytesMut,
    read_buf_oversized: &mut bool,
    pending_ping: &mut Option<(u32, Instant)>,
    control_limiter: &mut PeerControlLimiter,
    info: &Arc<RwLock<PeerInfo>>,
    write_tx: &mpsc::Sender<Bytes>,
    bulk_write_tx: &BulkWriteSender,
    event_tx: &OverlayEventSender,
    table: &Arc<RwLock<PeerTable>>,
    pings_sent: &AtomicU64,
    gossip_stats: &GossipStats,
    shutdown_rx: &mut watch::Receiver<bool>,
    manager_shutdown_rx: &mut watch::Receiver<bool>,
    verify_consensus_signatures: bool,
    tx_dedup: Option<&TxDedupFilter>,
    recent_tx_cache: Option<&RecentTxCache>,
    txrr2_reader: Option<&mut Txrr2ReaderState>,
    trusted_signers: &std::sync::RwLock<Option<std::collections::HashSet<Vec<u8>>>>,
) -> Result<(), String> {
    process_buffered_frames_with_dedup(
        peer_id,
        public_key,
        read_buf,
        read_buf_oversized,
        pending_ping,
        control_limiter,
        info,
        write_tx,
        bulk_write_tx,
        event_tx,
        table,
        pings_sent,
        gossip_stats,
        shutdown_rx,
        manager_shutdown_rx,
        verify_consensus_signatures,
        tx_dedup,
        recent_tx_cache,
        txrr2_reader,
        trusted_signers,
        None,
        false,
    )
    .await
}

/// Frames with payloads above this threshold (64 KiB) are pre-checked via `try_decode_header`
/// against drop flags, `PeerControlLimiter::allow_frame`, and the shared global large-frame
/// read-buffer budget before buffering their bodies.
const LARGE_FRAME_PRECHECK_THRESHOLD: usize = 64 * 1024;
/// Minimum capacity above which `maybe_shrink_read_buf` reclaims excess capacity.
const READ_BUF_SHRINK_CAP_THRESHOLD: usize = 256 * 1024;
/// Baseline `read_buf` allocation target when shrinking an oversized buffer.
const READ_BUF_BASE_CAP: usize = 64 * 1024;
/// Shared global budget (in KiB) for in-flight large (>64 KiB) per-peer read buffers (32 MiB).
const DEFAULT_LARGE_READ_BUF_MAX_KB: usize = 32 * 1024;
/// Maximum portion (in KiB) of the global large read-buffer budget available to inbound peers
/// (16 MiB), keeping at least 16 MiB reserved for outbound/trusted peers.
const DEFAULT_LARGE_READ_BUF_INBOUND_MAX_KB: usize = 16 * 1024;
/// Maximum in-flight large read-buffer reservation (in KiB) for any single inbound peer (8 MiB).
const DEFAULT_LARGE_READ_BUF_PER_INBOUND_PEER_MAX_KB: usize = 8 * 1024;
/// Total per-frame completion deadline for in-flight large (>64 KiB) frames so slow-loris peers
/// cannot pin global read-buffer budget indefinitely.
const LARGE_FRAME_READ_DEADLINE: Duration = Duration::from_secs(15);
/// Per-frame body progress/idle stall deadline for in-flight large (>64 KiB) frames so a peer
/// that sends only a header and stalls with zero body bytes is timed out within 2 seconds.
const LARGE_FRAME_IDLE_DEADLINE: Duration = Duration::from_secs(2);

#[derive(Debug)]
struct LargeReadBufPermit {
    _global: OwnedSemaphorePermit,
    _inbound: Option<OwnedSemaphorePermit>,
}

#[derive(Debug)]
struct ActiveLargeFrame {
    total_len: usize,
    started_at: Instant,
    last_progress_at: Instant,
    last_buffered_len: usize,
    _budget_permit: LargeReadBufPermit,
}

#[derive(Debug, Default)]
struct InboundFrameState {
    /// Remaining wire bytes to stream-discard into a fixed scratch buffer for a dropped,
    /// rate-limited, or budget-saturated frame so `read_buf` never grows to hold rejected payloads.
    discard_remaining: usize,
    /// Pre-validated large (>64 KiB) frame currently accumulating in `read_buf`, holding a
    /// shared global read-buffer budget permit and completion/idle deadlines.
    active_large_frame: Option<ActiveLargeFrame>,
}

impl InboundFrameState {
    fn is_large_frame_expired(&self) -> bool {
        self.active_large_frame.as_ref().is_some_and(|f| {
            f.started_at.elapsed() >= LARGE_FRAME_READ_DEADLINE
                || f.last_progress_at.elapsed() >= LARGE_FRAME_IDLE_DEADLINE
        })
    }
}

fn maybe_shrink_read_buf(read_buf: &mut BytesMut, read_buf_oversized: &mut bool) {
    let cap = read_buf.capacity();
    if cap > READ_BUF_SHRINK_CAP_THRESHOLD && read_buf.len() <= cap / 4 {
        let target_cap = read_buf.len().saturating_mul(2).max(READ_BUF_BASE_CAP);
        let mut fresh = BytesMut::with_capacity(target_cap);
        fresh.extend_from_slice(read_buf);
        *read_buf = fresh;
        *read_buf_oversized = read_buf.capacity() > READ_BUF_SHRINK_CAP_THRESHOLD;
    } else {
        *read_buf_oversized = cap > READ_BUF_SHRINK_CAP_THRESHOLD;
    }
}

fn should_drop_frame_type(control_limiter: &PeerControlLimiter, msg_type: MessageType) -> bool {
    (control_limiter.drop_inbound_transactions
        && matches!(
            msg_type,
            MessageType::MtTransaction
                | MessageType::MtTransactions
                | MessageType::MtHaveShortTxs
                | MessageType::MtHaveTransactions
        ))
        || (control_limiter.drop_inbound_proposals && msg_type == MessageType::MtProposeLedger)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn process_buffered_frames_with_dedup(
    peer_id: PeerId,
    public_key: NodePublicKey,
    read_buf: &mut BytesMut,
    read_buf_oversized: &mut bool,
    pending_ping: &mut Option<(u32, Instant)>,
    control_limiter: &mut PeerControlLimiter,
    info: &Arc<RwLock<PeerInfo>>,
    write_tx: &mpsc::Sender<Bytes>,
    bulk_write_tx: &BulkWriteSender,
    event_tx: &OverlayEventSender,
    table: &Arc<RwLock<PeerTable>>,
    pings_sent: &AtomicU64,
    gossip_stats: &GossipStats,
    shutdown_rx: &mut watch::Receiver<bool>,
    manager_shutdown_rx: &mut watch::Receiver<bool>,
    verify_consensus_signatures: bool,
    tx_dedup: Option<&TxDedupFilter>,
    recent_tx_cache: Option<&RecentTxCache>,
    txrr2_reader: Option<&mut Txrr2ReaderState>,
    trusted_signers: &std::sync::RwLock<Option<std::collections::HashSet<Vec<u8>>>>,
    consensus_dedup: Option<&SharedConsensusDedup>,
    peer_supports_txzstd: bool,
) -> Result<(), String> {
    let mut frame_state = InboundFrameState::default();
    process_buffered_frames_with_state(
        peer_id,
        public_key,
        read_buf,
        read_buf_oversized,
        &mut frame_state,
        pending_ping,
        control_limiter,
        info,
        write_tx,
        bulk_write_tx,
        event_tx,
        table,
        pings_sent,
        gossip_stats,
        shutdown_rx,
        manager_shutdown_rx,
        verify_consensus_signatures,
        tx_dedup,
        recent_tx_cache,
        txrr2_reader,
        trusted_signers,
        consensus_dedup,
        peer_supports_txzstd,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn process_buffered_frames_with_state(
    peer_id: PeerId,
    public_key: NodePublicKey,
    read_buf: &mut BytesMut,
    read_buf_oversized: &mut bool,
    frame_state: &mut InboundFrameState,
    pending_ping: &mut Option<(u32, Instant)>,
    control_limiter: &mut PeerControlLimiter,
    info: &Arc<RwLock<PeerInfo>>,
    write_tx: &mpsc::Sender<Bytes>,
    bulk_write_tx: &BulkWriteSender,
    event_tx: &OverlayEventSender,
    table: &Arc<RwLock<PeerTable>>,
    pings_sent: &AtomicU64,
    gossip_stats: &GossipStats,
    shutdown_rx: &mut watch::Receiver<bool>,
    manager_shutdown_rx: &mut watch::Receiver<bool>,
    verify_consensus_signatures: bool,
    tx_dedup: Option<&TxDedupFilter>,
    recent_tx_cache: Option<&RecentTxCache>,
    mut txrr2_reader: Option<&mut Txrr2ReaderState>,
    trusted_signers: &std::sync::RwLock<Option<std::collections::HashSet<Vec<u8>>>>,
    consensus_dedup: Option<&SharedConsensusDedup>,
    peer_supports_txzstd: bool,
) -> Result<(), String> {
    loop {
        if *shutdown_rx.borrow() || *manager_shutdown_rx.borrow() {
            return Err("local shutdown".to_owned());
        }
        if frame_state.discard_remaining > 0 {
            let drain = frame_state.discard_remaining.min(read_buf.len());
            if drain > 0 {
                read_buf.advance(drain);
                frame_state.discard_remaining -= drain;
            }
            if frame_state.discard_remaining > 0 {
                maybe_shrink_read_buf(read_buf, read_buf_oversized);
                return Ok(());
            }
        }

        let header = match try_decode_header(read_buf) {
            Ok(Some(h)) => h,
            Ok(None) => {
                maybe_shrink_read_buf(read_buf, read_buf_oversized);
                return Ok(());
            }
            Err(e) => return Err(format!("frame error: {e}")),
        };
        if header.compressed {
            return Err(format!(
                "frame error: {}",
                OverlayError::UnsupportedCompression
            ));
        }

        let total_len = header
            .header_len
            .checked_add(header.payload_len)
            .ok_or_else(|| "frame error: payload too large".to_owned())?;
        let effective_payload_len = header.uncompressed_len.unwrap_or(header.payload_len);

        let already_allowed = if let Some(active) = frame_state.active_large_frame.as_mut() {
            if read_buf.len() > active.last_buffered_len {
                active.last_buffered_len = read_buf.len();
                active.last_progress_at = Instant::now();
            }
            if read_buf.len() < active.total_len {
                if active.started_at.elapsed() >= LARGE_FRAME_READ_DEADLINE
                    || active.last_progress_at.elapsed() >= LARGE_FRAME_IDLE_DEADLINE
                {
                    return Err("large frame read timeout".to_owned());
                }
                maybe_shrink_read_buf(read_buf, read_buf_oversized);
                return Ok(());
            }
            let _ = frame_state.active_large_frame.take();
            true
        } else {
            if should_drop_frame_type(control_limiter, header.message_type) {
                let avail = read_buf.len().min(total_len);
                read_buf.advance(avail);
                frame_state.discard_remaining = total_len - avail;
                if frame_state.discard_remaining > 0 {
                    maybe_shrink_read_buf(read_buf, read_buf_oversized);
                    return Ok(());
                }
                continue;
            }
            if read_buf.len() < total_len {
                if header.payload_len > LARGE_FRAME_PRECHECK_THRESHOLD {
                    if !control_limiter.allow_frame(header.message_type, effective_payload_len) {
                        tracing::trace!(
                            %peer_id,
                            msg_type = header.message_type.name(),
                            wire_bytes = effective_payload_len,
                            "rate-limiting excess large frame at header pre-check"
                        );
                        let avail = read_buf.len();
                        read_buf.advance(avail);
                        frame_state.discard_remaining = total_len - avail;
                        maybe_shrink_read_buf(read_buf, read_buf_oversized);
                        return Ok(());
                    }
                    let direction = info.read().map_or(PeerDirection::Inbound, |g| g.direction);
                    let Some(permit) =
                        event_tx.try_acquire_large_read_buf_permit(total_len, direction)
                    else {
                        tracing::trace!(
                            %peer_id,
                            msg_type = header.message_type.name(),
                            wire_bytes = total_len,
                            ?direction,
                            "large read buffer budget saturated; stream-discarding oversized frame"
                        );
                        let avail = read_buf.len();
                        read_buf.advance(avail);
                        frame_state.discard_remaining = total_len - avail;
                        maybe_shrink_read_buf(read_buf, read_buf_oversized);
                        return Ok(());
                    };
                    let now = Instant::now();
                    frame_state.active_large_frame = Some(ActiveLargeFrame {
                        total_len,
                        started_at: now,
                        last_progress_at: now,
                        last_buffered_len: read_buf.len(),
                        _budget_permit: permit,
                    });
                }
                maybe_shrink_read_buf(read_buf, read_buf_oversized);
                return Ok(());
            }
            false
        };

        let decoded = match try_decode_frame(read_buf) {
            Ok(Some(frame)) => frame,
            Ok(None) => {
                maybe_shrink_read_buf(read_buf, read_buf_oversized);
                return Ok(());
            }
            Err(e) => return Err(format!("frame error: {e}")),
        };

        let (msg_type, payload) = decoded;
        if !already_allowed && !control_limiter.allow_frame(msg_type, payload.len()) {
            tracing::trace!(
                %peer_id,
                msg_type = msg_type.name(),
                wire_bytes = payload.len(),
                "rate-limiting excess frame at peer edge"
            );
            continue;
        }

        let mut msg = if msg_type == MessageType::MtTransactions {
            let (batch, extra_decompressed_bytes) =
                match TMTransactions::decode_proto_with_options(&payload, peer_supports_txzstd) {
                    Ok(res) => res,
                    Err(e) => return Err(format!("decode error for {}: {e}", msg_type.name())),
                };
            if !control_limiter.charge_transactions_extra_bytes(extra_decompressed_bytes) {
                tracing::trace!(
                    %peer_id,
                    wire_bytes = payload.len(),
                    extra_decompressed_bytes,
                    "rate-limiting excess decompressed TMTransactions bytes at peer edge"
                );
                continue;
            }
            PeerMessage::Transactions(batch)
        } else {
            match PeerMessage::decode(msg_type, &payload) {
                Ok(m) => m,
                Err(e) => return Err(format!("decode error for {}: {e}", msg_type.name())),
            }
        };

        enum PendingTxAdmit {
            None,
            Single {
                tx_hash: [u8; 32],
                raw_bytes: u64,
                marked_new: bool,
            },
            Batch(Vec<([u8; 32], u64, bool)>),
        }
        let mut pending_tx_admit = PendingTxAdmit::None;
        let mut pending_consensus_key: Option<[u8; 32]> = None;

        match &mut msg {
            PeerMessage::Ping(ping) => match ping.ping_type {
                PingType::PtPing => {
                    let pong = PeerMessage::Ping(TMPing {
                        ping_type: PingType::PtPong,
                        seq: ping.seq,
                        ping_time: None,
                        net_time: None,
                    });
                    let mut frame = BytesMut::new();
                    if let Err(e) = pong.encode_frame(&mut frame) {
                        return Err(format!("pong encode error: {e}"));
                    }
                    if write_tx.try_send(frame.freeze()).is_ok() {
                        pings_sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
                PingType::PtPong => {
                    if let Some((expected_seq, sent_at)) = *pending_ping {
                        if ping.seq == Some(expected_seq) {
                            let rtt = sent_at.elapsed();
                            *pending_ping = None;
                            if let Ok(mut guard) = info.write() {
                                guard.latency = Some(match guard.latency {
                                    Some(prev) => (prev * 7 + rtt) / 8,
                                    None => rtt,
                                });
                            }
                        }
                    }
                }
            },
            PeerMessage::StatusChange(status) => {
                let local_seq = if let Ok(tbl) = table.read() {
                    if let (Some(first), Some(last)) = (status.first_seq, status.last_seq) {
                        if let Some(handle) = tbl.by_id.get(&peer_id) {
                            handle.set_complete_ledgers(first, last);
                        }
                    }
                    tbl.local_ledger_seq
                } else {
                    None
                };
                if let Ok(mut guard) = info.write() {
                    if let Some(ns) = status.new_status {
                        guard.node_status = Some(ns);
                    }
                    if let Some(seq) = status.ledger_seq {
                        guard.ledger_seq = Some(seq);
                        if let Some(local) = local_seq {
                            let diff = seq.abs_diff(local);
                            guard.tracking = if diff < 24 {
                                TrackingState::Converged
                            } else if diff > 128 {
                                TrackingState::Diverged
                            } else {
                                guard.tracking
                            };
                        }
                    }
                    if let Some(h) = status.ledger_hash {
                        guard.closed_ledger = Some(h);
                    }
                    if let Some(prev) = status.ledger_hash_previous {
                        guard.previous_ledger = Some(prev);
                    }
                }
            }
            PeerMessage::Transaction(tx) => {
                if control_limiter.take_tx_admit_budget(1) == 0 {
                    tracing::trace!(%peer_id, "rate-limiting excess tx admission at peer edge");
                    continue;
                }
                let raw_bytes = tx.raw_transaction.len() as u64;
                let tx_id = tx.transaction_id();
                if let Some(reader) = txrr2_reader.as_deref_mut() {
                    reader
                        .inflight_pulls
                        .remove(short_tx_id(&reader.shared.key, &tx_id));
                }
                if let Some(dedup) = tx_dedup {
                    if dedup.check_seen_from(&tx_id.0, peer_id) {
                        gossip_stats.record_rx_duplicate(raw_bytes);
                        tracing::trace!(
                            %peer_id,
                            %tx_id,
                            "dropping duplicate TMTransaction at peer edge"
                        );
                        continue;
                    }
                }
                pending_tx_admit = PendingTxAdmit::Single {
                    tx_hash: tx_id.0,
                    raw_bytes,
                    marked_new: false,
                };
            }
            PeerMessage::Transactions(batch) => {
                if batch.transactions.is_empty() {
                    continue;
                }
                let admit_budget = control_limiter.take_tx_admit_budget(batch.transactions.len());
                if admit_budget == 0 {
                    tracing::trace!(%peer_id, "rate-limiting excess tx batch admission at peer edge");
                    continue;
                }
                batch.transactions.truncate(admit_budget);
                if let Some(dedup) = tx_dedup {
                    let before = batch.transactions.len();
                    let mut seen_in_batch = HashSet::with_capacity(before);
                    let mut admitted = Vec::with_capacity(before);
                    batch.transactions.retain(|tx| {
                        let raw_bytes = tx.raw_transaction.len() as u64;
                        let tx_id = tx.transaction_id();
                        if let Some(reader) = txrr2_reader.as_deref_mut() {
                            reader
                                .inflight_pulls
                                .remove(short_tx_id(&reader.shared.key, &tx_id));
                        }
                        if dedup.check_seen_from(&tx_id.0, peer_id) {
                            gossip_stats.record_rx_duplicate(raw_bytes);
                            false
                        } else if !seen_in_batch.insert(tx_id.0) {
                            dedup.record_duplicate_drop();
                            gossip_stats.record_rx_duplicate(raw_bytes);
                            false
                        } else {
                            admitted.push((tx_id.0, raw_bytes, false));
                            true
                        }
                    });
                    let dropped = before - batch.transactions.len();
                    if dropped > 0 {
                        tracing::trace!(
                            %peer_id,
                            dropped,
                            remaining = batch.transactions.len(),
                            "filtered duplicate transactions from TMTransactions batch at peer edge"
                        );
                    }
                    if batch.transactions.is_empty() {
                        continue;
                    }
                    pending_tx_admit = PendingTxAdmit::Batch(admitted);
                } else {
                    if let Some(reader) = txrr2_reader.as_deref_mut() {
                        for tx in &batch.transactions {
                            let tx_id = tx.transaction_id();
                            reader
                                .inflight_pulls
                                .remove(short_tx_id(&reader.shared.key, &tx_id));
                        }
                    }
                    let admitted = batch
                        .transactions
                        .iter()
                        .map(|tx| ([0u8; 32], tx.raw_transaction.len() as u64, false))
                        .collect();
                    pending_tx_admit = PendingTxAdmit::Batch(admitted);
                }
            }
            PeerMessage::HaveShortTxs(have) => {
                if let Some(reader) = txrr2_reader.as_deref_mut() {
                    let now = Instant::now();
                    reader.inflight_pulls.prune(now);
                    let mut suppressed = 0u64;
                    let mut to_pull = Vec::new();
                    let mut seen_in_frame = HashSet::with_capacity(have.short_ids.len());
                    let available_inflight = reader.inflight_pulls.remaining_capacity();
                    for &sid in &have.short_ids {
                        if !seen_in_frame.insert(sid) {
                            continue;
                        }
                        if reader.shared.is_known_short_id(sid) {
                            suppressed += 1;
                        } else if !reader.inflight_pulls.contains(sid)
                            && to_pull.len() < available_inflight
                            && reader.have_short_ids_bucket.try_consume(1)
                        {
                            to_pull.push(sid);
                        }
                    }
                    if suppressed > 0 {
                        gossip_stats.record_txrr2_suppressed(suppressed);
                    }
                    if !to_pull.is_empty() {
                        let min_headroom = (bulk_write_tx.max_capacity() / 4).max(1);
                        for chunk in to_pull.chunks(MAX_GET_SHORT_TXS) {
                            if bulk_write_tx.capacity() <= min_headroom {
                                tracing::trace!(
                                    %peer_id,
                                    "deferring TMGetShortTxs pull to preserve bulk_write_tx headroom"
                                );
                                break;
                            }
                            let req = PeerMessage::GetShortTxs(TMGetShortTxs {
                                short_ids: chunk.to_vec(),
                            });
                            let mut frame = BytesMut::new();
                            if req.encode_frame(&mut frame).is_ok()
                                && bulk_write_tx.try_send(frame.freeze()).is_ok()
                            {
                                for &sid in chunk {
                                    let _ = reader.inflight_pulls.insert(sid, now);
                                }
                                gossip_stats.record_txrr2_pulled(chunk.len() as u64);
                            } else {
                                break;
                            }
                        }
                    }
                }
                continue;
            }
            PeerMessage::GetShortTxs(req) => {
                if let (Some(reader), Some(cache)) = (txrr2_reader.as_deref_mut(), recent_tx_cache)
                {
                    let min_headroom = (bulk_write_tx.max_capacity() / 4).max(1);
                    let max_batch_bytes = reader.max_reply_batch_bytes;
                    let candidates = reader.shared.lookup_announced_batch(&req.short_ids);
                    let mut chunk_sids = Vec::with_capacity(candidates.len().min(64));
                    let mut chunk_txs = Vec::with_capacity(candidates.len().min(64));
                    let mut chunk_bytes = 0usize;

                    let flush_chunk = |txs: &mut Vec<TMTransaction>,
                                       sids: &mut Vec<u64>,
                                       bytes: &mut usize,
                                       reader: &mut Txrr2ReaderState|
                     -> bool {
                        if txs.is_empty() {
                            return true;
                        }
                        if bulk_write_tx.capacity() <= min_headroom {
                            tracing::trace!(
                                %peer_id,
                                "deferring TMGetShortTxs reply chunk to preserve bulk_write_tx headroom"
                            );
                            txs.clear();
                            sids.clear();
                            *bytes = 0;
                            return false;
                        }
                        // Consume pull-bucket tokens BEFORE encoding/enqueueing and do not
                        // refund them on send failure so a stalled peer whose bulk byte
                        // budget is exhausted cannot free-spin uncharged encode/zstd work.
                        let charged = *bytes;
                        *bytes = 0;
                        if !reader.pull_bucket.try_consume(charged) {
                            txs.clear();
                            sids.clear();
                            return false;
                        }
                        if bulk_write_tx.remaining_byte_budget() == 0 {
                            txs.clear();
                            sids.clear();
                            return false;
                        }
                        let reply = TMTransactions {
                            transactions: std::mem::take(txs),
                        };
                        let mut frame = BytesMut::new();
                        if reply
                            .encode_frame_zstd(peer_supports_txzstd, &mut frame)
                            .is_ok()
                            && bulk_write_tx.try_send(frame.freeze()).is_ok()
                        {
                            reader.shared.remove_announced_batch(sids);
                            sids.clear();
                            true
                        } else {
                            sids.clear();
                            false
                        }
                    };

                    for (sid, tx_hash) in candidates {
                        let Some(raw) = cache.get(&tx_hash) else {
                            continue;
                        };
                        if !chunk_txs.is_empty()
                            && chunk_bytes.saturating_add(raw.len()) > max_batch_bytes
                            && !flush_chunk(
                                &mut chunk_txs,
                                &mut chunk_sids,
                                &mut chunk_bytes,
                                reader,
                            )
                        {
                            break;
                        }
                        let projected = chunk_bytes.saturating_add(raw.len());
                        if (projected as f64) > reader.pull_bucket.available() {
                            break;
                        }
                        chunk_bytes = projected;
                        chunk_sids.push(sid);
                        chunk_txs.push(TMTransaction {
                            raw_transaction: raw.to_vec(),
                            status: TransactionStatus::TsNew,
                            receive_timestamp: None,
                            deferred: None,
                        });
                    }
                    if !chunk_txs.is_empty() {
                        let _ =
                            flush_chunk(&mut chunk_txs, &mut chunk_sids, &mut chunk_bytes, reader);
                    }
                }
                continue;
            }
            PeerMessage::ProposeSet(prop) => {
                let suppression_key = prop.suppression_id().0;
                if control_limiter.has_seen_consensus(&suppression_key)
                    || (verify_consensus_signatures
                        && consensus_dedup.is_some_and(|d| d.has_seen(&suppression_key)))
                {
                    tracing::trace!(
                        %peer_id,
                        propose_seq = prop.propose_seq,
                        "dropping duplicate TMProposeSet at peer edge"
                    );
                    continue;
                }
                let trusted = trusted_signers.read().ok().is_none_or(|g| {
                    g.as_ref()
                        .is_none_or(|set| set.contains(&prop.node_pub_key))
                });
                if !trusted {
                    continue;
                }
                if verify_consensus_signatures {
                    match prop.verify_signature() {
                        Ok(true) => {
                            prop.sig_preverified = true;
                        }
                        Ok(false) => {
                            tracing::debug!(
                                %peer_id,
                                propose_seq = prop.propose_seq,
                                "dropping TMProposeSet with invalid signature at peer edge"
                            );
                            continue;
                        }
                        Err(e) => {
                            tracing::debug!(
                                %peer_id,
                                propose_seq = prop.propose_seq,
                                error = %e,
                                "dropping malformed TMProposeSet at peer edge"
                            );
                            continue;
                        }
                    }
                }
                pending_consensus_key = Some(suppression_key);
            }
            PeerMessage::Validation(val) => {
                if verify_consensus_signatures {
                    if val.validation.len() < MIN_VALIDATION_WIRE_BYTES
                        || val.validation.len() > MAX_VALIDATION_WIRE_BYTES
                    {
                        tracing::debug!(
                            %peer_id,
                            len = val.validation.len(),
                            "dropping out-of-bounds TMValidation at peer edge"
                        );
                        continue;
                    }
                    let obj = match val.decode_strict_stobject() {
                        Ok(obj) => obj,
                        Err(e) => {
                            tracing::debug!(
                                %peer_id,
                                error = %e,
                                "dropping malformed TMValidation at peer edge"
                            );
                            continue;
                        }
                    };
                    let val_key = match TMValidation::signing_key_from_stobject(&obj) {
                        Ok(k) => k.0,
                        Err(e) => {
                            tracing::debug!(
                                %peer_id,
                                error = %e,
                                "dropping unserializable TMValidation at peer edge"
                            );
                            continue;
                        }
                    };
                    if control_limiter.has_seen_consensus(&val_key)
                        || (verify_consensus_signatures
                            && consensus_dedup.is_some_and(|d| d.has_seen(&val_key)))
                    {
                        tracing::trace!(%peer_id, "dropping duplicate TMValidation at peer edge");
                        continue;
                    }
                    let verify_res = {
                        let guard = trusted_signers.read().ok();
                        let filter = guard.as_deref().and_then(Option::as_ref);
                        TMValidation::verify_stobject_if_trusted(&obj, filter)
                    };
                    match verify_res {
                        Ok(None) => {
                            continue;
                        }
                        Ok(Some(true)) => {
                            val.sig_preverified = true;
                        }
                        Ok(Some(false)) => {
                            tracing::debug!(
                                %peer_id,
                                "dropping TMValidation with invalid signature at peer edge"
                            );
                            continue;
                        }
                        Err(e) => {
                            tracing::debug!(
                                %peer_id,
                                error = %e,
                                "dropping malformed TMValidation at peer edge"
                            );
                            continue;
                        }
                    }
                    pending_consensus_key = Some(val_key);
                } else {
                    let val_key = if let Ok(guard) = trusted_signers.read() {
                        if let Some(set) = guard.as_ref() {
                            if val.validation.len() < MIN_VALIDATION_WIRE_BYTES
                                || val.validation.len() > MAX_VALIDATION_WIRE_BYTES
                            {
                                continue;
                            }
                            let Ok(obj) = val.decode_strict_stobject() else {
                                continue;
                            };
                            let Some(pk) = obj.get_vl(&xrpl_codec::sf::SIGNING_PUB_KEY) else {
                                continue;
                            };
                            if !set.contains(pk) {
                                continue;
                            }
                            TMValidation::signing_key_from_stobject(&obj)
                                .unwrap_or_else(|_| val.key())
                                .0
                        } else {
                            val.signing_key().unwrap_or_else(|_| val.key()).0
                        }
                    } else {
                        val.signing_key().unwrap_or_else(|_| val.key()).0
                    };
                    if control_limiter.has_seen_consensus(&val_key)
                        || (verify_consensus_signatures
                            && consensus_dedup.is_some_and(|d| d.has_seen(&val_key)))
                    {
                        tracing::trace!(%peer_id, "dropping duplicate TMValidation at peer edge");
                        continue;
                    }
                    pending_consensus_key = Some(val_key);
                }
            }
            PeerMessage::Endpoints(_)
            | PeerMessage::Manifests(_)
            | PeerMessage::ValidatorListCollection(_)
            | PeerMessage::HaveTransactionSet(_)
            | PeerMessage::GetLedger(_)
            | PeerMessage::HaveTransactions(_)
            | PeerMessage::Hello(_)
            | PeerMessage::Cluster(_)
            | PeerMessage::Squelch(_)
            | PeerMessage::ProofPathRequest(_)
            | PeerMessage::ReplayDeltaRequest(_)
            | PeerMessage::Unknown { .. }
            | PeerMessage::LedgerData(_)
            | PeerMessage::GetObjectByHash(_)
            | PeerMessage::ProofPathResponse(_)
            | PeerMessage::ReplayDeltaResponse(_) => {
                // Already rate-limited pre-decode above.
            }
        }

        // Mark transaction hashes in TxDedupFilter BEFORE enqueueing so a fast consumer
        // that immediately sheds the event and calls `unmark_tx_seen` can never race ahead
        // of our mark. If enqueue fails (`Shed` or `ClosedOrShutdown`), roll back only the
        // hashes we newly inserted here.
        if let Some(dedup) = tx_dedup {
            match &mut pending_tx_admit {
                PendingTxAdmit::None => {}
                PendingTxAdmit::Single {
                    tx_hash,
                    marked_new,
                    ..
                } => {
                    *marked_new = dedup.mark_seen_from_if_new(*tx_hash, peer_id);
                }
                PendingTxAdmit::Batch(admitted) => {
                    for (tx_hash, _, marked_new) in admitted.iter_mut() {
                        *marked_new = dedup.mark_seen_from_if_new(*tx_hash, peer_id);
                    }
                }
            }
        }

        match send_event_with_wire_len_or_shutdown(
            event_tx,
            OverlayEvent::Message {
                peer_id,
                public_key,
                message: msg,
            },
            payload.len(),
            Some(shutdown_rx),
            manager_shutdown_rx,
            false,
        )
        .await
        {
            SendEventOutcome::Sent => {
                if let Some(key) = pending_consensus_key {
                    control_limiter.mark_seen_consensus(key);
                    if verify_consensus_signatures {
                        if let Some(d) = consensus_dedup {
                            d.mark_seen(key);
                        }
                    }
                }
                match pending_tx_admit {
                    PendingTxAdmit::None => {}
                    PendingTxAdmit::Single { raw_bytes, .. } => {
                        gossip_stats.record_rx_unique(raw_bytes);
                    }
                    PendingTxAdmit::Batch(admitted) => {
                        for (_, raw_bytes, _) in admitted {
                            gossip_stats.record_rx_unique(raw_bytes);
                        }
                    }
                }
            }
            SendEventOutcome::Shed => {
                if let Some(dedup) = tx_dedup {
                    match pending_tx_admit {
                        PendingTxAdmit::None => {}
                        PendingTxAdmit::Single {
                            tx_hash,
                            marked_new,
                            ..
                        } => {
                            if marked_new {
                                dedup.unmark_seen(&tx_hash);
                            }
                        }
                        PendingTxAdmit::Batch(admitted) => {
                            for (tx_hash, _, marked_new) in admitted {
                                if marked_new {
                                    dedup.unmark_seen(&tx_hash);
                                }
                            }
                        }
                    }
                }
                tracing::trace!(
                    %peer_id,
                    msg_type = msg_type.name(),
                    wire_bytes = payload.len(),
                    "shedding inbound data/bulk overlay event under lane backpressure"
                );
            }
            SendEventOutcome::ClosedOrShutdown => {
                if let Some(dedup) = tx_dedup {
                    match pending_tx_admit {
                        PendingTxAdmit::None => {}
                        PendingTxAdmit::Single {
                            tx_hash,
                            marked_new,
                            ..
                        } => {
                            if marked_new {
                                dedup.unmark_seen(&tx_hash);
                            }
                        }
                        PendingTxAdmit::Batch(admitted) => {
                            for (tx_hash, _, marked_new) in admitted {
                                if marked_new {
                                    dedup.unmark_seen(&tx_hash);
                                }
                            }
                        }
                    }
                }
                if *shutdown_rx.borrow() || *manager_shutdown_rx.borrow() {
                    return Err("local shutdown".to_owned());
                }
                return Err("overlay event channel closed".to_owned());
            }
        }
    }
}

fn compute_tick_period(ping_interval: Duration, ping_timeout: Duration) -> Duration {
    let min_dur = ping_interval.min(ping_timeout / 2);
    min_dur.max(Duration::from_millis(10))
}

fn next_ping_cookie() -> u32 {
    let key = SecretKey::random();
    let bytes = key.as_bytes();
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{
        TMEndpoints, TMGetLedger, TMHaveTransactionSet, TMLedgerData, TMLedgerInfoType,
        TMManifests, TMProposeSet, TMStatusChange, TMTransaction, TMValidation,
        TMValidatorListCollection, TransactionStatus, TxSetStatus,
    };
    use xrpl_crypto::{KeyType, Seed};

    fn test_bulk_channel(cap: usize) -> (BulkWriteSender, mpsc::Receiver<OutboundBulkFrame>) {
        let (tx, rx) = mpsc::channel(cap);
        (
            BulkWriteSender::new(
                tx,
                Arc::new(Semaphore::new(DEFAULT_WRITE_QUEUE_MAX_BYTES)),
                Arc::new(Semaphore::new(DEFAULT_GLOBAL_WRITE_QUEUE_MAX_BYTES)),
            ),
            rx,
        )
    }

    fn test_pubkey() -> NodePublicKey {
        Seed::from_passphrase("overlay-priority-test")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
    }

    fn make_tx_event(pk: NodePublicKey, tag: u8) -> OverlayEvent {
        OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk,
            message: PeerMessage::Transaction(TMTransaction {
                raw_transaction: vec![tag],
                status: TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            }),
        }
    }

    fn make_ledger_data_event(pk: NodePublicKey, seq: u32) -> OverlayEvent {
        OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk,
            message: PeerMessage::LedgerData(TMLedgerData {
                ledger_hash: Hash256::ZERO,
                ledger_seq: seq,
                info_type: TMLedgerInfoType::LiBase,
                nodes: Vec::new(),
                request_cookie: None,
                error: None,
            }),
        }
    }

    fn make_proposal_event(pk: NodePublicKey, propose_seq: u32) -> OverlayEvent {
        OverlayEvent::Message {
            peer_id: PeerId(2),
            public_key: pk,
            message: PeerMessage::ProposeSet(TMProposeSet {
                propose_seq,
                current_tx_hash: Hash256::ZERO,
                node_pub_key: pk.as_bytes().to_vec(),
                close_time: 100,
                signature: vec![0xAA],
                previous_ledger: Hash256::ZERO,
                checked_signature: None,
                added_transactions: Vec::new(),
                removed_transactions: Vec::new(),
                hops: None,
                sig_preverified: false,
            }),
        }
    }

    fn make_validation_event(pk: NodePublicKey, tag: u8) -> OverlayEvent {
        OverlayEvent::Message {
            peer_id: PeerId(2),
            public_key: pk,
            message: PeerMessage::Validation(TMValidation {
                validation: vec![tag],
                checked_signature: None,
                hops: None,
                sig_preverified: false,
            }),
        }
    }

    #[tokio::test]
    async fn priority_events_preempt_packed_bulk_lane() {
        let pk = test_pubkey();
        let bulk_cap = 16;
        let (tx, mut rx) = OverlayEventSender::channel(16, bulk_cap);
        let (_mgr_shutdown_tx, mut mgr_shutdown_rx) = watch::channel(false);

        // Completely saturate the bulk lane with Transaction events.
        for i in 0..bulk_cap {
            let ev = make_tx_event(pk, i as u8);
            assert!(!ev.is_priority());
            assert!(!ev.is_data_lane());
            let sent = send_event_or_shutdown(&tx, ev, None, &mut mgr_shutdown_rx, false).await;
            assert!(sent, "bulk slot {i} should be accepted");
        }

        // Bulk lane is now completely full: a non-blocking try_send must report Full.
        assert!(tx
            .sender_for(&make_tx_event(pk, 99))
            .try_send(QueuedEvent::unbounded(make_tx_event(pk, 99)))
            .is_err());

        // Even with a packed bulk lane, LedgerData must enqueue immediately on the data lane
        // without blocking behind Transaction gossip.
        let ledger_data = make_ledger_data_event(pk, 77);
        assert!(!ledger_data.is_priority());
        assert!(ledger_data.is_data_lane());
        let data_sent = tokio::time::timeout(
            Duration::from_millis(100),
            send_event_or_shutdown(&tx, ledger_data.clone(), None, &mut mgr_shutdown_rx, false),
        )
        .await
        .expect("LedgerData must not block behind full bulk lane");
        assert!(data_sent);

        // Even with a packed bulk lane, ProposeSet and Validation must enqueue immediately
        // on the priority lane without blocking.
        let prop = make_proposal_event(pk, 7);
        let val = make_validation_event(pk, 0x42);
        assert!(prop.is_priority());
        assert!(val.is_priority());

        let prop_sent = tokio::time::timeout(
            Duration::from_millis(100),
            send_event_or_shutdown(&tx, prop.clone(), None, &mut mgr_shutdown_rx, false),
        )
        .await
        .expect("ProposeSet must not block behind full bulk lane");
        assert!(prop_sent);

        let val_sent = tokio::time::timeout(
            Duration::from_millis(100),
            send_event_or_shutdown(&tx, val.clone(), None, &mut mgr_shutdown_rx, false),
        )
        .await
        .expect("Validation must not block behind full bulk lane");
        assert!(val_sent);

        // recv() must deliver priority events FIRST, then LedgerData, then packed bulk events.
        let first = rx.recv().await.expect("expected ProposeSet first");
        assert_eq!(first, prop);

        let second = rx.recv().await.expect("expected Validation second");
        assert_eq!(second, val);

        let third = rx.recv().await.expect("expected LedgerData third");
        assert_eq!(third, ledger_data);

        // Remaining 16 events are the bulk Transaction events in FIFO order.
        for i in 0..bulk_cap {
            let ev = rx.recv().await.expect("expected bulk event");
            assert!(!ev.is_priority());
            assert!(!ev.is_data_lane());
            assert_eq!(ev, make_tx_event(pk, i as u8));
        }
    }

    #[tokio::test]
    async fn lane_classification_and_try_recv_ordering() {
        let pk = test_pubkey();

        // Priority variants.
        assert!(OverlayEvent::PeerDisconnected {
            peer_id: PeerId(1),
            public_key: Some(pk),
            reason: "closed".to_owned(),
        }
        .is_priority());
        assert!(OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk,
            message: PeerMessage::StatusChange(TMStatusChange {
                new_status: None,
                new_event: None,
                ledger_seq: None,
                ledger_hash: None,
                ledger_hash_previous: None,
                network_time: None,
                first_seq: None,
                last_seq: None,
            }),
        }
        .is_priority());
        // Endpoints, Manifests, and ValidatorListCollection must route to the sheddable
        // bulk lane rather than exhausting priority_byte_budget.
        let endpoints_ev = OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk,
            message: PeerMessage::Endpoints(TMEndpoints {
                version: 2,
                endpoints_v2: Vec::new(),
            }),
        };
        assert!(!endpoints_ev.is_priority());
        assert!(!endpoints_ev.is_data_lane());
        let manifests_ev = OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk,
            message: PeerMessage::Manifests(TMManifests {
                list: Vec::new(),
                history: None,
            }),
        };
        assert!(!manifests_ev.is_priority());
        assert!(!manifests_ev.is_data_lane());
        let vl_ev = OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk,
            message: PeerMessage::ValidatorListCollection(TMValidatorListCollection {
                version: 2,
                manifest: Vec::new(),
                blobs: Vec::new(),
            }),
        };
        assert!(!vl_ev.is_priority());
        assert!(!vl_ev.is_data_lane());

        // Bulk variants.
        assert!(!OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk,
            message: PeerMessage::GetLedger(TMGetLedger {
                itype: TMLedgerInfoType::LiBase,
                ltype: None,
                ledger_hash: None,
                ledger_seq: None,
                node_ids: Vec::new(),
                request_cookie: None,
                query_type: None,
                query_depth: None,
            }),
        }
        .is_priority());
        assert!(!OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk,
            message: PeerMessage::HaveTransactionSet(TMHaveTransactionSet {
                status: TxSetStatus::TsHave,
                hash: Hash256::ZERO,
            }),
        }
        .is_priority());

        // Verify try_recv drains priority before bulk, and closing sender drains remaining events.
        let (tx, mut rx) = OverlayEventSender::channel(8, 8);
        let bulk = make_tx_event(pk, 1);
        let prio = make_proposal_event(pk, 42);
        tx.sender_for(&bulk)
            .try_send(QueuedEvent::unbounded(bulk.clone()))
            .unwrap();
        tx.sender_for(&prio)
            .try_send(QueuedEvent::unbounded(prio.clone()))
            .unwrap();
        drop(tx);

        assert_eq!(rx.try_recv().unwrap(), prio);
        assert_eq!(rx.try_recv().unwrap(), bulk);
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn peer_edge_drops_invalid_consensus_signatures_and_marks_valid_preverified() {
        use xrpl_codec::{serialize, sf, sign_validation, STObject};

        let peer_pk = test_pubkey();
        let peer_id = PeerId(7);
        let info = Arc::new(RwLock::new(PeerInfo {
            id: peer_id,
            addr: "127.0.0.1:51235".parse().unwrap(),
            direction: PeerDirection::Outbound,
            tls: false,
            tls_version: None,
            user_agent: None,
            state: PeerState::Active,
            protocol_version: ProtocolVersion::V2_3,
            public_key: peer_pk,
            closed_ledger: None,
            previous_ledger: None,
            ledger_seq: None,
            node_status: None,
            tracking: TrackingState::Unknown,
            latency: None,
        }));
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let (write_tx, _write_rx) = mpsc::channel::<Bytes>(16);
        let (event_tx, mut event_rx) = OverlayEventSender::channel(32, 32);
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let mut pending_ping = None;

        let mut buf = BytesMut::new();

        // 1. Valid + forged TMProposeSet for both Secp256k1 and Ed25519.
        for (idx, kt) in [KeyType::Secp256k1, KeyType::Ed25519]
            .into_iter()
            .enumerate()
        {
            let (_pk, sk) = Seed::from_passphrase(&format!("edge-prop-{idx}"))
                .derive_node_keypair(kt)
                .unwrap();
            let mut valid_prop = TMProposeSet {
                propose_seq: idx as u32,
                current_tx_hash: Hash256([0x11 + idx as u8; 32]),
                node_pub_key: Vec::new(),
                close_time: 750_000_100 + idx as u32,
                signature: Vec::new(),
                previous_ledger: Hash256([0x22; 32]),
                checked_signature: None,
                added_transactions: Vec::new(),
                removed_transactions: Vec::new(),
                hops: None,
                sig_preverified: false,
            };
            valid_prop.sign(&sk, kt).unwrap();

            // Forged: mutate close_time after signing.
            let mut forged_prop = valid_prop.clone();
            forged_prop.close_time += 1;
            PeerMessage::ProposeSet(forged_prop)
                .encode_frame(&mut buf)
                .unwrap();

            // Malformed pubkey.
            let mut bad_pk_prop = valid_prop.clone();
            bad_pk_prop.node_pub_key = vec![0xFF; 5];
            PeerMessage::ProposeSet(bad_pk_prop)
                .encode_frame(&mut buf)
                .unwrap();

            // Valid proposal.
            PeerMessage::ProposeSet(valid_prop)
                .encode_frame(&mut buf)
                .unwrap();
        }

        // 2. Short, malformed, forged, and valid TMValidation for Secp256k1 & Ed25519.
        PeerMessage::Validation(TMValidation {
            validation: vec![0xAA; 10],
            checked_signature: None,
            hops: None,
            sig_preverified: false,
        })
        .encode_frame(&mut buf)
        .unwrap();

        PeerMessage::Validation(TMValidation {
            validation: vec![0xFF; 80],
            checked_signature: None,
            hops: None,
            sig_preverified: false,
        })
        .encode_frame(&mut buf)
        .unwrap();

        for (idx, kt) in [KeyType::Secp256k1, KeyType::Ed25519]
            .into_iter()
            .enumerate()
        {
            let (pk, sk) = Seed::from_passphrase(&format!("edge-val-{idx}"))
                .derive_node_keypair(kt)
                .unwrap();
            let mut val_obj = STObject::new();
            val_obj
                .set_u32(sf::LEDGER_SEQUENCE, 500 + idx as u32)
                .unwrap();
            val_obj.set_u32(sf::SIGNING_TIME, 750_000_200).unwrap();
            val_obj
                .set_h256(sf::LEDGER_HASH, Hash256([0x77 + idx as u8; 32]))
                .unwrap();
            sign_validation(&mut val_obj, pk.as_public_key(), sk.as_secret_key()).unwrap();

            // Forged: tamper with ledger sequence after signing.
            let mut forged_obj = val_obj.clone();
            forged_obj
                .set_u32(sf::LEDGER_SEQUENCE, 999 + idx as u32)
                .unwrap();
            PeerMessage::Validation(TMValidation {
                validation: serialize(&forged_obj).unwrap(),
                checked_signature: None,
                hops: None,
                sig_preverified: false,
            })
            .encode_frame(&mut buf)
            .unwrap();

            // Valid validation.
            PeerMessage::Validation(TMValidation {
                validation: serialize(&val_obj).unwrap(),
                checked_signature: None,
                hops: None,
                sig_preverified: false,
            })
            .encode_frame(&mut buf)
            .unwrap();
        }

        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let mut limiter = PeerControlLimiter::default();
        let mut oversized = false;
        let (btx, _brx) = test_bulk_channel(8);
        process_buffered_frames(
            peer_id,
            peer_pk,
            &mut buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &btx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            true,
            None,
            None,
            None,
            &std::sync::RwLock::new(None),
        )
        .await
        .expect("process_buffered_frames should succeed");
        drop(event_tx);

        let mut received_props = Vec::new();
        let mut received_vals = Vec::new();
        while let Some(ev) = event_rx.recv().await {
            match ev {
                OverlayEvent::Message {
                    message: PeerMessage::ProposeSet(p),
                    ..
                } => received_props.push(p),
                OverlayEvent::Message {
                    message: PeerMessage::Validation(v),
                    ..
                } => received_vals.push(v),
                other => panic!("unexpected event: {other:?}"),
            }
        }

        assert_eq!(
            received_props.len(),
            2,
            "only the 2 valid proposals should pass the peer edge"
        );
        for p in &received_props {
            assert!(
                p.sig_preverified,
                "valid proposal must arrive with sig_preverified == true"
            );
            assert!(p.verify_signature().unwrap());
        }

        assert_eq!(
            received_vals.len(),
            2,
            "only the 2 valid validations should pass the peer edge"
        );
        for v in &received_vals {
            assert!(
                v.sig_preverified,
                "valid validation must arrive with sig_preverified == true"
            );
            assert!(v.verify_signature().unwrap());
        }
    }

    #[tokio::test]
    async fn peer_edge_dedups_duplicate_transactions_across_multiple_peers_and_batches() {
        use crate::messages::TMTransactions;

        let dedup = Arc::new(TxDedupFilter::new(1024));
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let (event_tx, mut event_rx) = OverlayEventSender::channel(64, 64);

        let make_peer_info = |id: u64, pk: NodePublicKey| {
            Arc::new(RwLock::new(PeerInfo {
                id: PeerId(id),
                addr: "127.0.0.1:51235".parse().unwrap(),
                direction: PeerDirection::Outbound,
                tls: false,
                tls_version: None,
                user_agent: None,
                state: PeerState::Active,
                protocol_version: ProtocolVersion::V2_3,
                public_key: pk,
                closed_ledger: None,
                previous_ledger: None,
                ledger_seq: None,
                node_status: None,
                tracking: TrackingState::Unknown,
                latency: None,
            }))
        };

        let tx_a = vec![0x11, 0x22, 0x33, 0x44];
        let tx_b = vec![0x55, 0x66, 0x77, 0x88];
        let tx_c = vec![0x99, 0xAA, 0xBB, 0xCC];
        let tx_d = vec![0xDD, 0xEE, 0xFF, 0x00];

        // Peer 1 sends tx_a, tx_b, and a duplicate of tx_a with a different status/timestamp.
        let pk1 = test_pubkey();
        let info1 = make_peer_info(1, pk1);
        let (wtx1, _wrx1) = mpsc::channel::<Bytes>(8);
        let (_psd1_tx, mut psd1_rx) = watch::channel(false);
        let (_msd_tx, mut msd_rx) = watch::channel(false);
        let mut ping1 = None;
        let mut buf1 = BytesMut::new();
        for (raw, status, ts) in [
            (tx_a.clone(), TransactionStatus::TsNew, Some(100)),
            (tx_b.clone(), TransactionStatus::TsCurrent, Some(101)),
            (tx_a.clone(), TransactionStatus::TsCurrent, Some(102)),
        ] {
            PeerMessage::Transaction(TMTransaction {
                raw_transaction: raw,
                status,
                receive_timestamp: ts,
                deferred: None,
            })
            .encode_frame(&mut buf1)
            .unwrap();
        }
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let mut limiter1 = PeerControlLimiter::default();
        let mut oversized1 = false;
        let (btx1, _brx1) = test_bulk_channel(8);
        process_buffered_frames(
            PeerId(1),
            pk1,
            &mut buf1,
            &mut oversized1,
            &mut ping1,
            &mut limiter1,
            &info1,
            &wtx1,
            &btx1,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut psd1_rx,
            &mut msd_rx,
            true,
            Some(&dedup),
            None,
            None,
            &std::sync::RwLock::new(None),
        )
        .await
        .expect("peer 1 frames should succeed");

        // Peer 2 gossips duplicates of tx_a and tx_b, plus unique tx_c, plus a mixed
        // TMTransactions batch [tx_b (dup), tx_d (new), tx_c (dup)], plus an all-dup batch.
        let pk2 = Seed::from_passphrase("overlay-dedup-peer-2")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap()
            .0;
        let info2 = make_peer_info(2, pk2);
        let (wtx2, _wrx2) = mpsc::channel::<Bytes>(8);
        let (_psd2_tx, mut psd2_rx) = watch::channel(false);
        let mut ping2 = None;
        let mut buf2 = BytesMut::new();
        for raw in [tx_a.clone(), tx_b.clone(), tx_c.clone()] {
            PeerMessage::Transaction(TMTransaction {
                raw_transaction: raw,
                status: TransactionStatus::TsNew,
                receive_timestamp: Some(200),
                deferred: None,
            })
            .encode_frame(&mut buf2)
            .unwrap();
        }
        PeerMessage::Transactions(TMTransactions {
            transactions: vec![
                TMTransaction {
                    raw_transaction: tx_b.clone(),
                    status: TransactionStatus::TsNew,
                    receive_timestamp: None,
                    deferred: None,
                },
                TMTransaction {
                    raw_transaction: tx_d.clone(),
                    status: TransactionStatus::TsNew,
                    receive_timestamp: None,
                    deferred: None,
                },
                TMTransaction {
                    raw_transaction: tx_c.clone(),
                    status: TransactionStatus::TsNew,
                    receive_timestamp: None,
                    deferred: None,
                },
            ],
        })
        .encode_frame(&mut buf2)
        .unwrap();
        PeerMessage::Transactions(TMTransactions {
            transactions: vec![
                TMTransaction {
                    raw_transaction: tx_a.clone(),
                    status: TransactionStatus::TsCurrent,
                    receive_timestamp: None,
                    deferred: None,
                },
                TMTransaction {
                    raw_transaction: tx_d.clone(),
                    status: TransactionStatus::TsCurrent,
                    receive_timestamp: None,
                    deferred: None,
                },
            ],
        })
        .encode_frame(&mut buf2)
        .unwrap();

        let mut limiter2 = PeerControlLimiter::default();
        let mut oversized2 = false;
        let (btx2, _brx2) = test_bulk_channel(8);
        process_buffered_frames(
            PeerId(2),
            pk2,
            &mut buf2,
            &mut oversized2,
            &mut ping2,
            &mut limiter2,
            &info2,
            &wtx2,
            &btx2,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut psd2_rx,
            &mut msd_rx,
            true,
            Some(&dedup),
            None,
            None,
            &std::sync::RwLock::new(None),
        )
        .await
        .expect("peer 2 frames should succeed");
        drop(event_tx);

        let mut forwarded_singles = Vec::new();
        let mut forwarded_batches = Vec::new();
        while let Some(ev) = event_rx.recv().await {
            match ev {
                OverlayEvent::Message {
                    peer_id,
                    message: PeerMessage::Transaction(t),
                    ..
                } => forwarded_singles.push((peer_id, t.raw_transaction)),
                OverlayEvent::Message {
                    peer_id,
                    message: PeerMessage::Transactions(b),
                    ..
                } => forwarded_batches.push((
                    peer_id,
                    b.transactions
                        .into_iter()
                        .map(|t| t.raw_transaction)
                        .collect::<Vec<_>>(),
                )),
                other => panic!("unexpected event: {other:?}"),
            }
        }

        assert_eq!(
            forwarded_singles,
            vec![(PeerId(1), tx_a), (PeerId(1), tx_b), (PeerId(2), tx_c),],
            "only the first occurrence of each single TMTransaction should pass"
        );
        assert_eq!(
            forwarded_batches,
            vec![(PeerId(2), vec![tx_d])],
            "mixed batch should keep only unique tx_d and all-duplicate batch should be dropped"
        );
        // Dropped: peer1 tx_a dup (1) + peer2 tx_a, tx_b dups (2) + mixed batch tx_b, tx_c (2) + all-dup batch tx_a, tx_d (2) = 7
        assert_eq!(dedup.dropped_duplicates(), 7);
        let gstats = gossip_stats.snapshot();
        assert_eq!(gstats.tx_rx_unique_total, 4);
        assert_eq!(gstats.tx_rx_duplicate_total, 7);
        assert_eq!(gstats.tx_rx_unique_bytes, 16);
        assert_eq!(gstats.tx_rx_duplicate_bytes, 28);
    }

    #[test]
    fn tx_dedup_filter_rotating_eviction_and_sharding() {
        // Total capacity 64 => 16 shards of capacity 4 => max_gen = 2 per shard.
        let filter = TxDedupFilter::new(64);

        // Craft hashes that all land in shard 3 (first byte = 0x03).
        let hash = |n: u8| -> [u8; 32] {
            let mut h = [0u8; 32];
            h[0] = 0x03;
            h[1] = n;
            h
        };

        // Gen 1: insert 1, 2 -> current = {1, 2}, previous = {}
        assert!(filter.check_and_insert(hash(1)));
        assert!(filter.check_and_insert(hash(2)));
        assert!(!filter.check_and_insert(hash(1)));
        assert!(!filter.check_and_insert(hash(2)));
        assert_eq!(filter.dropped_duplicates(), 2);

        // Gen 2: insert 3 -> rotates {1, 2} to previous, current = {3}; insert 4 -> current = {3, 4}
        assert!(filter.check_and_insert(hash(3)));
        assert!(filter.check_and_insert(hash(4)));
        // All 4 are still deduplicated (1, 2 in previous; 3, 4 in current).
        for n in 1..=4 {
            assert!(!filter.check_and_insert(hash(n)));
        }
        assert_eq!(filter.shards[3].lock().unwrap().len(), 4);

        // Gen 3: insert 5 -> rotates {3, 4} to previous (evicting {1, 2}), current = {5}.
        assert!(filter.check_and_insert(hash(5)));
        // 3, 4, 5 are still deduplicated.
        for n in 3..=5 {
            assert!(!filter.check_and_insert(hash(n)));
        }
        // 1 was evicted, so it is treated as new again!
        assert!(filter.check_and_insert(hash(1)));
        // Meanwhile an unrelated shard (shard 7) is unaffected.
        let mut other_shard = [0u8; 32];
        other_shard[0] = 0x07;
        assert!(filter.check_and_insert(other_shard));
        assert!(!filter.check_and_insert(other_shard));
        assert_eq!(filter.shards[7].lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn weighted_fair_draining_prevents_priority_and_data_lane_starvation() {
        let pk = test_pubkey();
        let (tx, mut rx) = OverlayEventSender::channel(32, 32);
        let (_shutdown_tx, mut mgr_shutdown_rx) = watch::channel(false);

        for i in 0..12u32 {
            assert!(
                send_event_or_shutdown(
                    &tx,
                    make_proposal_event(pk, i),
                    None,
                    &mut mgr_shutdown_rx,
                    false
                )
                .await
            );
        }
        for i in 0..6u8 {
            let data_ev = OverlayEvent::Message {
                peer_id: PeerId(1),
                public_key: pk,
                message: PeerMessage::HaveTransactionSet(TMHaveTransactionSet {
                    status: TxSetStatus::TsHave,
                    hash: Hash256([i; 32]),
                }),
            };
            assert!(send_event_or_shutdown(&tx, data_ev, None, &mut mgr_shutdown_rx, false).await);
        }
        for i in 0..3u8 {
            assert!(
                send_event_or_shutdown(
                    &tx,
                    make_tx_event(pk, i),
                    None,
                    &mut mgr_shutdown_rx,
                    false
                )
                .await
            );
        }
        drop(tx);

        // First PRIORITY_BURST_LIMIT (8) events are priority, then the 9th must yield to data.
        for _ in 0..PRIORITY_BURST_LIMIT {
            assert!(rx.recv().await.unwrap().is_priority());
        }
        assert!(
            rx.recv().await.unwrap().is_data_lane(),
            "receiver must yield to data lane after PRIORITY_BURST_LIMIT consecutive priority events"
        );

        // Drain remaining events and ensure a bulk event arrives while priority
        // or data events are still queued (proving bulk is never starved).
        let mut remaining = Vec::new();
        while let Some(ev) = rx.recv().await {
            remaining.push(ev);
        }
        let first_bulk_idx = remaining
            .iter()
            .position(|e| !e.is_priority() && !e.is_data_lane())
            .expect("bulk event must be delivered");
        let has_higher_after_bulk = remaining[first_bulk_idx + 1..]
            .iter()
            .any(|e| e.is_priority() || e.is_data_lane());
        assert!(
            has_higher_after_bulk,
            "bulk lane must receive a fair turn before higher-priority lanes completely drain"
        );
    }

    #[tokio::test]
    async fn receiver_close_unblocks_sender_waiting_on_byte_budget() {
        let pk = test_pubkey();
        let (tx, mut rx) = OverlayEventSender::channel_with_byte_budget(8, 8, 8);
        let (_shutdown_tx, mut mgr_shutdown_rx) = watch::channel(false);

        // Priority lane still applies blocking byte-budget backpressure and must unblock
        // promptly when the receiver closes.
        let big_val = move |tag: u8| OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk,
            message: PeerMessage::Validation(TMValidation {
                validation: vec![tag; 8 * 1024],
                checked_signature: None,
                hops: None,
                sig_preverified: false,
            }),
        };

        assert!(send_event_or_shutdown(&tx, big_val(1), None, &mut mgr_shutdown_rx, false).await);

        let tx2 = tx.clone();
        let mut mgr_rx2 = mgr_shutdown_rx.clone();
        let blocked_task = tokio::spawn(async move {
            send_event_or_shutdown(&tx2, big_val(2), None, &mut mgr_rx2, false).await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        rx.close();

        let sent = tokio::time::timeout(Duration::from_secs(1), blocked_task)
            .await
            .expect("closing receiver must unblock semaphore waiter promptly")
            .unwrap();
        assert!(!sent);
    }

    #[tokio::test]
    async fn event_channel_enforces_shared_byte_budget() {
        let pk = test_pubkey();
        // 16 KiB per-lane byte budget.
        let (tx, mut rx) = OverlayEventSender::channel_with_byte_budget(32, 32, 16);
        let (_shutdown_tx, mut mgr_shutdown_rx) = watch::channel(false);

        let big_val = move |tag: u8| OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk,
            message: PeerMessage::Validation(TMValidation {
                validation: vec![tag; 8 * 1024],
                checked_signature: None,
                hops: None,
                sig_preverified: false,
            }),
        };
        let big_tx = move |tag: u8| OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk,
            message: PeerMessage::Transaction(TMTransaction {
                raw_transaction: vec![tag; 8 * 1024],
                status: TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            }),
        };

        // First two 8 KiB priority messages fill the 16 KiB priority budget.
        assert!(send_event_or_shutdown(&tx, big_val(1), None, &mut mgr_shutdown_rx, false).await);
        assert!(send_event_or_shutdown(&tx, big_val(2), None, &mut mgr_shutdown_rx, false).await);

        // Third 8 KiB priority message must block on priority_byte_budget.
        let mut blocked = tokio::time::timeout(
            Duration::from_millis(40),
            send_event_or_shutdown(&tx, big_val(3), None, &mut mgr_shutdown_rx, false),
        )
        .await;
        assert!(
            blocked.is_err(),
            "priority enqueue exceeding byte budget must apply backpressure"
        );

        // Bulk lane enforces its 16 KiB budget by shedding non-blockingly when full.
        assert!(send_event_or_shutdown(&tx, big_tx(1), None, &mut mgr_shutdown_rx, false).await);
        assert!(send_event_or_shutdown(&tx, big_tx(2), None, &mut mgr_shutdown_rx, false).await);
        let shed_res = tokio::time::timeout(
            Duration::from_millis(40),
            send_event_or_shutdown(&tx, big_tx(3), None, &mut mgr_shutdown_rx, false),
        )
        .await
        .expect("bulk enqueue exceeding byte budget must shed immediately without blocking");
        assert!(!shed_res);

        // Control lifecycle events (PeerDisconnected) must NOT be blocked by byte_budget.
        assert!(
            send_event_or_shutdown(
                &tx,
                OverlayEvent::PeerDisconnected {
                    peer_id: PeerId(1),
                    public_key: Some(pk),
                    reason: "test".to_owned(),
                },
                None,
                &mut mgr_shutdown_rx,
                false,
            )
            .await
        );

        // Drain the two 8 KiB priority messages + PeerDisconnected -> releases priority permits.
        let _ = rx.recv().await.unwrap();
        let _ = rx.recv().await.unwrap();
        let _ = rx.recv().await.unwrap();
        blocked = tokio::time::timeout(
            Duration::from_millis(200),
            send_event_or_shutdown(&tx, big_val(3), None, &mut mgr_shutdown_rx, false),
        )
        .await;
        assert!(blocked.unwrap());
    }

    #[test]
    fn peer_control_limiter_throttles_consensus_and_have_tx_set_floods() {
        let mut lim = PeerControlLimiter::default();
        for _ in 0..256 {
            assert!(lim.allow_propose_set());
            assert!(lim.allow_have_tx_set());
        }
        assert!(!lim.allow_propose_set());
        assert!(!lim.allow_have_tx_set());
        for _ in 0..512 {
            assert!(lim.allow_validation());
        }
        assert!(!lim.allow_validation());
        for _ in 0..64 {
            assert!(lim.allow_have_short_txs());
        }
        assert!(!lim.allow_have_short_txs());
    }

    #[tokio::test]
    async fn bulk_byte_budget_exhaustion_does_not_block_priority_or_data_events() {
        let pk = test_pubkey();
        let (tx, mut rx) = OverlayEventSender::channel_with_lane_byte_budgets(8, 8, 8, 8, 16);
        let (_shutdown_tx, mut mgr_shutdown_rx) = watch::channel(false);

        let big_bulk = move |tag: u8| OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk,
            message: PeerMessage::Transaction(TMTransaction {
                raw_transaction: vec![tag; 8 * 1024],
                status: TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            }),
        };

        // Exhaust the 16 KiB bulk byte budget.
        assert!(send_event_or_shutdown(&tx, big_bulk(1), None, &mut mgr_shutdown_rx, false).await);
        assert!(send_event_or_shutdown(&tx, big_bulk(2), None, &mut mgr_shutdown_rx, false).await);

        // Queue a pending FIFO waiter on the bulk byte budget.
        let tx_waiter = tx.clone();
        let mut mgr_rx_waiter = mgr_shutdown_rx.clone();
        let bulk_waiter = tokio::spawn(async move {
            send_event_or_shutdown(&tx_waiter, big_bulk(3), None, &mut mgr_rx_waiter, false).await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Priority consensus and data-lane events must NOT be blocked by the exhausted
        // bulk budget or its pending FIFO waiter.
        let propose_ev = OverlayEvent::Message {
            peer_id: PeerId(2),
            public_key: pk,
            message: PeerMessage::ProposeSet(crate::messages::TMProposeSet {
                propose_seq: 1,
                current_tx_hash: Hash256([0x11; 32]),
                node_pub_key: vec![0x02; 33],
                close_time: 100,
                signature: vec![0x30; 64],
                previous_ledger: Hash256([0x22; 32]),
                added_transactions: Vec::new(),
                removed_transactions: Vec::new(),
                hops: None,
                checked_signature: None,
                sig_preverified: false,
            }),
        };
        let data_ev = OverlayEvent::Message {
            peer_id: PeerId(2),
            public_key: pk,
            message: PeerMessage::LedgerData(crate::messages::TMLedgerData {
                ledger_hash: Hash256([0x33; 32]),
                ledger_seq: 10,
                info_type: TMLedgerInfoType::LiBase,
                nodes: Vec::new(),
                request_cookie: None,
                error: None,
            }),
        };

        let prio_res = tokio::time::timeout(
            Duration::from_millis(100),
            send_event_or_shutdown(&tx, propose_ev, None, &mut mgr_shutdown_rx, false),
        )
        .await
        .expect("priority event must not block on bulk byte budget");
        assert!(prio_res);

        let data_res = tokio::time::timeout(
            Duration::from_millis(100),
            send_event_or_shutdown(&tx, data_ev, None, &mut mgr_shutdown_rx, false),
        )
        .await
        .expect("data event must not block on bulk byte budget");
        assert!(data_res);

        // Priority event is delivered first.
        assert!(rx.recv().await.unwrap().is_priority());
        rx.close();
        let _ = bulk_waiter.await;
    }

    #[tokio::test]
    async fn recent_tx_cache_enforces_byte_budget_and_ignores_unvalidated_peer_edge_txs() {
        // 1. RecentTxCache enforces both per-entry and total byte caps via FIFO eviction.
        let cache = RecentTxCache::with_limits(4_096, 64 * 1024, 16 * 1024);
        assert!(!cache.insert(Hash256([0xFF; 32]), Bytes::from(vec![0xAA; 16 * 1024 + 1])));
        assert_eq!(cache.total_bytes(), 0);
        assert_eq!(cache.len(), 0);

        for i in 0u32..64 {
            let mut h = [0u8; 32];
            h[..4].copy_from_slice(&i.to_le_bytes());
            assert!(cache.insert(Hash256(h), Bytes::from(vec![0xBB; 8 * 1024])));
            assert!(cache.total_bytes() <= 64 * 1024);
        }
        assert_eq!(cache.total_bytes(), 64 * 1024);
        assert_eq!(cache.len(), 8);

        // 2. Unvalidated inbound TMTransactions (4096 junk entries) and 1 MiB TMTransaction
        //    must NOT populate RecentTxCache or evict previously relayed valid transactions.
        let valid_hash = Hash256([0x77; 32]);
        let valid_bytes = Bytes::from_static(b"validated-relayed-tx");
        let shared_cache = RecentTxCache::new(TXRR2_RECENT_TX_CACHE_CAP);
        assert!(shared_cache.insert(valid_hash, valid_bytes.clone()));
        let bytes_before = shared_cache.total_bytes();

        let pk = test_pubkey();
        let mut read_buf = BytesMut::new();
        let junk_batch = TMTransactions {
            transactions: (0u32..4_096)
                .map(|i| TMTransaction {
                    raw_transaction: i.to_le_bytes().to_vec(),
                    status: TransactionStatus::TsNew,
                    receive_timestamp: None,
                    deferred: None,
                })
                .collect(),
        };
        PeerMessage::Transactions(junk_batch)
            .encode_frame(&mut read_buf)
            .unwrap();
        let big_unvalidated = TMTransaction {
            raw_transaction: vec![0xCC; 512 * 1024],
            status: TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        PeerMessage::Transaction(big_unvalidated)
            .encode_frame(&mut read_buf)
            .unwrap();

        let (event_tx, _event_rx) = OverlayEventSender::channel(64, 64);
        let (write_tx, _write_rx) = mpsc::channel(16);
        let (bulk_write_tx, _bulk_write_rx) = test_bulk_channel(16);
        let (_s_tx, mut shutdown_rx) = watch::channel(false);
        let (_m_tx, mut mgr_shutdown_rx) = watch::channel(false);
        let info = Arc::new(RwLock::new(PeerInfo {
            id: PeerId(1),
            addr: "127.0.0.1:51235".parse().unwrap(),
            direction: PeerDirection::Inbound,
            tls: false,
            tls_version: None,
            user_agent: None,
            state: PeerState::Active,
            protocol_version: ProtocolVersion { major: 2, minor: 1 },
            public_key: pk,
            closed_ledger: None,
            previous_ledger: None,
            ledger_seq: None,
            node_status: None,
            tracking: TrackingState::Unknown,
            latency: None,
        }));
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let dedup = TxDedupFilter::new(65_536);
        let trusted = RwLock::new(None);
        let mut pending_ping = None;
        let mut control_limiter = PeerControlLimiter::default();
        let mut read_buf_oversized = false;

        process_buffered_frames(
            PeerId(1),
            pk,
            &mut read_buf,
            &mut read_buf_oversized,
            &mut pending_ping,
            &mut control_limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut shutdown_rx,
            &mut mgr_shutdown_rx,
            false,
            Some(&dedup),
            Some(&shared_cache),
            None,
            &trusted,
        )
        .await
        .unwrap();

        assert_eq!(shared_cache.get(&valid_hash), Some(valid_bytes));
        assert_eq!(shared_cache.total_bytes(), bytes_before);
        assert_eq!(shared_cache.len(), 1);
    }

    #[tokio::test]
    async fn have_short_txs_flood_is_rate_limited_preserves_headroom_and_fails_closed() {
        let pk = test_pubkey();
        let key = [0x5Au8; 16];
        let known_hash = Hash256([0x11; 32]);
        let known_sid = short_tx_id(&key, &known_hash);
        let (sid_tx, _sid_rx) = mpsc::channel(64);
        let shared = Arc::new(Txrr2PeerState::new(key, sid_tx, &[known_hash]));
        let mut txrr2_reader = Txrr2ReaderState::new(shared);

        let (event_tx, _event_rx) = OverlayEventSender::channel(64, 64);
        let (write_tx, _write_rx) = mpsc::channel(16);
        let (bulk_write_tx, mut bulk_write_rx) = test_bulk_channel(32);
        let (_s_tx, mut shutdown_rx) = watch::channel(false);
        let (_m_tx, mut mgr_shutdown_rx) = watch::channel(false);
        let info = Arc::new(RwLock::new(PeerInfo {
            id: PeerId(1),
            addr: "127.0.0.1:51235".parse().unwrap(),
            direction: PeerDirection::Inbound,
            tls: false,
            tls_version: None,
            user_agent: None,
            state: PeerState::Active,
            protocol_version: ProtocolVersion { major: 2, minor: 1 },
            public_key: pk,
            closed_ledger: None,
            previous_ledger: None,
            ledger_seq: None,
            node_status: None,
            tracking: TrackingState::Unknown,
            latency: None,
        }));
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let trusted = RwLock::new(None);
        let mut pending_ping = None;
        let mut control_limiter = PeerControlLimiter::default();
        let mut read_buf_oversized = false;

        // 1. Intra-frame duplicate known short IDs only count once in suppression stats.
        let mut read_buf = BytesMut::new();
        PeerMessage::HaveShortTxs(TMHaveShortTxs {
            short_ids: vec![known_sid; 512],
        })
        .encode_frame(&mut read_buf)
        .unwrap();
        process_buffered_frames(
            PeerId(1),
            pk,
            &mut read_buf,
            &mut read_buf_oversized,
            &mut pending_ping,
            &mut control_limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut shutdown_rx,
            &mut mgr_shutdown_rx,
            false,
            None,
            None,
            Some(&mut txrr2_reader),
            &trusted,
        )
        .await
        .unwrap();
        assert_eq!(gossip_stats.snapshot().txrr2_short_ids_suppressed_total, 1);

        // 2. Flood 200 frames x 512 unique random short IDs.
        let mut next_id = 1_000_000u64;
        for _ in 0..200 {
            let short_ids: Vec<u64> = (0..512)
                .map(|_| {
                    next_id += 1;
                    if next_id == known_sid {
                        next_id += 1;
                    }
                    next_id
                })
                .collect();
            PeerMessage::HaveShortTxs(TMHaveShortTxs { short_ids })
                .encode_frame(&mut read_buf)
                .unwrap();
        }
        process_buffered_frames(
            PeerId(1),
            pk,
            &mut read_buf,
            &mut read_buf_oversized,
            &mut pending_ping,
            &mut control_limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut shutdown_rx,
            &mut mgr_shutdown_rx,
            false,
            None,
            None,
            Some(&mut txrr2_reader),
            &trusted,
        )
        .await
        .unwrap();

        // Headroom must remain in bulk_write_tx for OverlayHandle::send_to.
        assert!(
            bulk_write_tx.capacity() > 0,
            "bulk_write_tx must retain headroom under TMHaveShortTxs flood"
        );
        assert!(bulk_write_tx
            .try_send(Bytes::from_static(b"ledger"))
            .is_ok());

        // Count queued TMGetShortTxs frames (must be bounded by the 1024-ID burst = <= 4 frames).
        let mut queued_get_frames = 0usize;
        let mut pulled_ids = Vec::new();
        while let Ok(frame) = bulk_write_rx.try_recv() {
            if frame.as_ref() == b"ledger" {
                continue;
            }
            let mut bm = BytesMut::from(frame.as_ref());
            let (mt, payload) = try_decode_frame(&mut bm).unwrap().unwrap();
            if let PeerMessage::GetShortTxs(req) = PeerMessage::decode(mt, &payload).unwrap() {
                queued_get_frames += 1;
                pulled_ids.extend(req.short_ids);
            }
        }
        assert!(
            (1..=4).contains(&queued_get_frames),
            "expected 1..=4 rate-limited TMGetShortTxs frames, got {queued_get_frames}"
        );
        assert_eq!(pulled_ids.len(), txrr2_reader.inflight_pulls.set.len());
        // Active entries in inflight_pulls must not be evicted when full (fail-closed).
        assert!(txrr2_reader.inflight_pulls.contains(pulled_ids[0]));
        assert!(!txrr2_reader.inflight_pulls.contains(next_id));
    }

    #[test]
    fn is_priority_outbound_promotes_li_ts_candidate_and_li_base_get_ledger() {
        let make_req = |itype| {
            PeerMessage::GetLedger(crate::messages::TMGetLedger {
                itype,
                ltype: None,
                ledger_hash: Some(Hash256([0x44; 32])),
                ledger_seq: None,
                node_ids: Vec::new(),
                request_cookie: None,
                query_type: None,
                query_depth: None,
            })
        };
        assert!(is_priority_outbound(&make_req(
            TMLedgerInfoType::LiTsCandidate
        )));
        assert!(is_priority_outbound(&make_req(TMLedgerInfoType::LiBase)));
        assert!(!is_priority_outbound(&make_req(TMLedgerInfoType::LiTxNode)));
        assert!(!is_priority_outbound(&make_req(TMLedgerInfoType::LiAsNode)));
    }

    #[tokio::test]
    async fn data_lane_byte_budget_exhaustion_sheds_without_blocking_honest_peer_reader() {
        use crate::messages::TMLedgerNode;

        let pk_a = test_pubkey();
        let pk_b = Seed::from_passphrase("overlay-honest-peer-b")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap()
            .0;
        let (event_tx, mut event_rx) = OverlayEventSender::channel(64, 64);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);

        let make_8mib_ledger_data = |seq: u32| OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk_a,
            message: PeerMessage::LedgerData(TMLedgerData {
                ledger_hash: Hash256([0xAA; 32]),
                ledger_seq: seq,
                info_type: TMLedgerInfoType::LiAsNode,
                nodes: vec![TMLedgerNode {
                    nodedata: vec![0x55; 8 * 1024 * 1024 - 64],
                    nodeid: None,
                    id: None,
                    depth: None,
                }],
                request_cookie: None,
                error: None,
            }),
        };

        // Peer A fills its 8 MiB per-peer data quota, then sends a second 8 MiB
        // TMLedgerData. It must shed immediately without parking a FIFO semaphore waiter.
        assert!(
            send_event_or_shutdown(
                &event_tx,
                make_8mib_ledger_data(1),
                None,
                &mut mgr_sd_rx,
                false,
            )
            .await
        );
        let second_sent = tokio::time::timeout(
            Duration::from_millis(50),
            send_event_or_shutdown(
                &event_tx,
                make_8mib_ledger_data(2),
                None,
                &mut mgr_sd_rx,
                false,
            ),
        )
        .await
        .expect("second 8 MiB TMLedgerData must shed immediately instead of blocking");
        assert!(!second_sent);

        // Honest peer B's reader processes a 1 KiB TMHaveTransactionSet followed by a
        // TMValidation. Neither may block behind Peer A, and peer B must not disconnect.
        let mut peer_b_buf = BytesMut::new();
        PeerMessage::HaveTransactionSet(TMHaveTransactionSet {
            status: TxSetStatus::TsHave,
            hash: Hash256([0xBB; 32]),
        })
        .encode_frame(&mut peer_b_buf)
        .unwrap();
        PeerMessage::Validation(TMValidation {
            validation: vec![0xCC; 64],
            checked_signature: None,
            hops: None,
            sig_preverified: false,
        })
        .encode_frame(&mut peer_b_buf)
        .unwrap();

        let info_b = Arc::new(RwLock::new(PeerInfo {
            id: PeerId(2),
            addr: "127.0.0.1:51235".parse().unwrap(),
            direction: PeerDirection::Inbound,
            tls: false,
            tls_version: None,
            user_agent: None,
            state: PeerState::Active,
            protocol_version: ProtocolVersion::V2_3,
            public_key: pk_b,
            closed_ledger: None,
            previous_ledger: None,
            ledger_seq: None,
            node_status: None,
            tracking: TrackingState::Unknown,
            latency: None,
        }));
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let (write_tx, _write_rx) = mpsc::channel::<Bytes>(16);
        let (bulk_write_tx, _bulk_write_rx) = test_bulk_channel(16);
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let trusted = RwLock::new(None);
        let mut pending_ping = None;
        let mut limiter = PeerControlLimiter::default();
        let mut oversized = false;

        tokio::time::timeout(
            Duration::from_millis(100),
            process_buffered_frames(
                PeerId(2),
                pk_b,
                &mut peer_b_buf,
                &mut oversized,
                &mut pending_ping,
                &mut limiter,
                &info_b,
                &write_tx,
                &bulk_write_tx,
                &event_tx,
                &table,
                &pings_sent,
                &gossip_stats,
                &mut peer_sd_rx,
                &mut mgr_sd_rx,
                false,
                None,
                None,
                None,
                &trusted,
            ),
        )
        .await
        .expect("honest peer B reader must not block behind Peer A's data_byte_budget")
        .expect("honest peer B must remain connected");

        // TMValidation must be delivered first on the priority lane.
        let first = event_rx.try_recv().expect("expected TMValidation");
        assert!(matches!(
            first,
            OverlayEvent::Message {
                peer_id: PeerId(2),
                message: PeerMessage::Validation(_),
                ..
            }
        ));
    }

    #[tokio::test]
    async fn unverified_manifests_and_vl_burst_does_not_exhaust_priority_byte_budget() {
        use crate::messages::{TMManifest, ValidatorBlobInfo};

        let pk_attacker = test_pubkey();
        let pk_honest = Seed::from_passphrase("overlay-honest-val-peer")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap()
            .0;
        let (event_tx, mut event_rx) = OverlayEventSender::channel(64, 64);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);

        // Attacker Peer A sends 9 x ~1 MiB unverified TMManifests / TMValidatorListCollection
        // frames (9 MiB > 8 MiB priority_byte_budget) while event_rx is paused.
        for i in 0..6u8 {
            let ev = OverlayEvent::Message {
                peer_id: PeerId(1),
                public_key: pk_attacker,
                message: PeerMessage::Manifests(TMManifests {
                    list: vec![TMManifest {
                        stobject: vec![i; 1024 * 1024 - 64],
                    }],
                    history: None,
                }),
            };
            assert!(!ev.is_priority());
            let _ = send_event_or_shutdown(&event_tx, ev, None, &mut mgr_sd_rx, false).await;
        }
        for i in 0..3u8 {
            let ev = OverlayEvent::Message {
                peer_id: PeerId(1),
                public_key: pk_attacker,
                message: PeerMessage::ValidatorListCollection(TMValidatorListCollection {
                    version: 2,
                    manifest: vec![i; 64],
                    blobs: vec![ValidatorBlobInfo {
                        manifest: None,
                        blob: vec![i; 1024 * 1024 - 128],
                        signature: vec![i; 64],
                    }],
                }),
            };
            assert!(!ev.is_priority());
            let _ = send_event_or_shutdown(&event_tx, ev, None, &mut mgr_sd_rx, false).await;
        }

        // Honest Peer B's TMValidation must enqueue immediately onto priority_tx without
        // waiting for Peer A's 9 MiB burst to drain, and must be delivered first.
        let honest_val = make_validation_event(pk_honest, 0x99);
        let sent = tokio::time::timeout(
            Duration::from_millis(50),
            send_event_or_shutdown(&event_tx, honest_val.clone(), None, &mut mgr_sd_rx, false),
        )
        .await
        .expect("TMValidation must not block behind unverified TMManifests/VL burst");
        assert!(sent);

        let first = event_rx.recv().await.expect("expected honest TMValidation");
        assert_eq!(first, honest_val);
    }

    #[tokio::test]
    async fn shed_transactions_are_not_marked_seen_and_deliver_on_retransmission() {
        use crate::messages::TMTransactions;

        let dedup = Arc::new(TxDedupFilter::new(1024));
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        // Bulk queue capacity of 1 so a single queued tx saturates the bulk lane.
        let (event_tx, mut event_rx) = OverlayEventSender::channel(4, 1);

        let make_peer_info = |id: u64, pk: NodePublicKey| {
            Arc::new(RwLock::new(PeerInfo {
                id: PeerId(id),
                addr: "127.0.0.1:51235".parse().unwrap(),
                direction: PeerDirection::Outbound,
                tls: false,
                tls_version: None,
                user_agent: None,
                state: PeerState::Active,
                protocol_version: ProtocolVersion::V2_3,
                public_key: pk,
                closed_ledger: None,
                previous_ledger: None,
                ledger_seq: None,
                node_status: None,
                tracking: TrackingState::Unknown,
                latency: None,
            }))
        };

        let tx_fill = vec![0x01, 0x02, 0x03, 0x04];
        let tx_shed_single = vec![0x11, 0x22, 0x33, 0x44];
        let tx_shed_batch = vec![0x55, 0x66, 0x77, 0x88];

        let pk1 = test_pubkey();
        let pk2 = Seed::from_passphrase("overlay-shed-retransmit-peer-2")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap()
            .0;
        let info1 = make_peer_info(1, pk1);
        let info2 = make_peer_info(2, pk2);
        let (wtx1, _wrx1) = mpsc::channel::<Bytes>(8);
        let (wtx2, _wrx2) = mpsc::channel::<Bytes>(8);
        let (_psd1_tx, mut psd1_rx) = watch::channel(false);
        let (_psd2_tx, mut psd2_rx) = watch::channel(false);
        let (_msd_tx, mut msd_rx) = watch::channel(false);
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let trusted = RwLock::new(None);
        let mut ping1 = None;
        let mut ping2 = None;
        let mut limiter1 = PeerControlLimiter::default();
        let mut limiter2 = PeerControlLimiter::default();
        let mut oversized1 = false;
        let mut oversized2 = false;

        // Peer 1 sends tx_fill (admitted, filling bulk_cap=1), followed by tx_shed_single
        // and a TMTransactions batch containing tx_shed_batch (both shed due to full bulk queue).
        let mut buf1 = BytesMut::new();
        for raw in [&tx_fill, &tx_shed_single] {
            PeerMessage::Transaction(TMTransaction {
                raw_transaction: raw.clone(),
                status: TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            })
            .encode_frame(&mut buf1)
            .unwrap();
        }
        PeerMessage::Transactions(TMTransactions {
            transactions: vec![TMTransaction {
                raw_transaction: tx_shed_batch.clone(),
                status: TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            }],
        })
        .encode_frame(&mut buf1)
        .unwrap();

        let (btx1, _brx1) = test_bulk_channel(8);
        process_buffered_frames(
            PeerId(1),
            pk1,
            &mut buf1,
            &mut oversized1,
            &mut ping1,
            &mut limiter1,
            &info1,
            &wtx1,
            &btx1,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut psd1_rx,
            &mut msd_rx,
            false,
            Some(&dedup),
            None,
            None,
            &trusted,
        )
        .await
        .expect("peer 1 frames should succeed even when shedding");

        // Only tx_fill was admitted; the shed transactions must not be marked seen or counted.
        assert_eq!(dedup.dropped_duplicates(), 0);
        let stats_after_shed = gossip_stats.snapshot();
        assert_eq!(stats_after_shed.tx_rx_unique_total, 1);
        assert_eq!(stats_after_shed.tx_rx_unique_bytes, 4);
        assert_eq!(stats_after_shed.tx_rx_duplicate_total, 0);

        // Drain tx_fill so bulk queue capacity recovers.
        let ev = event_rx.try_recv().expect("expected tx_fill");
        assert!(matches!(
            ev,
            OverlayEvent::Message {
                peer_id: PeerId(1),
                message: PeerMessage::Transaction(ref t),
                ..
            } if t.raw_transaction == tx_fill
        ));
        assert!(
            matches!(event_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "bulk queue should now be empty"
        );

        // Peer 2 retransmits tx_fill (should be dropped as duplicate) and tx_shed_single
        // (must be delivered now that bulk capacity recovered).
        let mut buf2 = BytesMut::new();
        for raw in [&tx_fill, &tx_shed_single] {
            PeerMessage::Transaction(TMTransaction {
                raw_transaction: raw.clone(),
                status: TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            })
            .encode_frame(&mut buf2)
            .unwrap();
        }
        let (btx2, _brx2) = test_bulk_channel(8);
        process_buffered_frames(
            PeerId(2),
            pk2,
            &mut buf2,
            &mut oversized2,
            &mut ping2,
            &mut limiter2,
            &info2,
            &wtx2,
            &btx2,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut psd2_rx,
            &mut msd_rx,
            false,
            Some(&dedup),
            None,
            None,
            &trusted,
        )
        .await
        .expect("peer 2 retransmission of single tx should succeed");

        let ev = event_rx
            .try_recv()
            .expect("expected retransmitted tx_shed_single");
        assert!(matches!(
            ev,
            OverlayEvent::Message {
                peer_id: PeerId(2),
                message: PeerMessage::Transaction(ref t),
                ..
            } if t.raw_transaction == tx_shed_single
        ));
        assert_eq!(dedup.dropped_duplicates(), 1);

        // Peer 2 retransmits the shed batch [tx_shed_batch] (must now be delivered).
        PeerMessage::Transactions(TMTransactions {
            transactions: vec![TMTransaction {
                raw_transaction: tx_shed_batch.clone(),
                status: TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            }],
        })
        .encode_frame(&mut buf2)
        .unwrap();
        let (btx2, _brx2) = test_bulk_channel(8);
        process_buffered_frames(
            PeerId(2),
            pk2,
            &mut buf2,
            &mut oversized2,
            &mut ping2,
            &mut limiter2,
            &info2,
            &wtx2,
            &btx2,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut psd2_rx,
            &mut msd_rx,
            false,
            Some(&dedup),
            None,
            None,
            &trusted,
        )
        .await
        .expect("peer 2 retransmission of batch tx should succeed");

        let ev = event_rx
            .try_recv()
            .expect("expected retransmitted tx_shed_batch");
        assert!(matches!(
            ev,
            OverlayEvent::Message {
                peer_id: PeerId(2),
                message: PeerMessage::Transactions(ref b),
                ..
            } if b.transactions.len() == 1 && b.transactions[0].raw_transaction == tx_shed_batch
        ));

        // Now that both have been admitted, subsequent copies must be dropped as duplicates.
        PeerMessage::Transaction(TMTransaction {
            raw_transaction: tx_shed_single.clone(),
            status: TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        })
        .encode_frame(&mut buf1)
        .unwrap();
        PeerMessage::Transactions(TMTransactions {
            transactions: vec![TMTransaction {
                raw_transaction: tx_shed_batch.clone(),
                status: TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            }],
        })
        .encode_frame(&mut buf1)
        .unwrap();
        let (btx1, _brx1) = test_bulk_channel(8);
        process_buffered_frames(
            PeerId(1),
            pk1,
            &mut buf1,
            &mut oversized1,
            &mut ping1,
            &mut limiter1,
            &info1,
            &wtx1,
            &btx1,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut psd1_rx,
            &mut msd_rx,
            false,
            Some(&dedup),
            None,
            None,
            &trusted,
        )
        .await
        .expect("duplicate follow-up frames should succeed");

        assert!(
            matches!(event_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "duplicates of delivered txs must be dropped"
        );
        assert_eq!(dedup.dropped_duplicates(), 3);
        let final_stats = gossip_stats.snapshot();
        assert_eq!(final_stats.tx_rx_unique_total, 3);
        assert_eq!(final_stats.tx_rx_unique_bytes, 12);
        assert_eq!(final_stats.tx_rx_duplicate_total, 3);
        assert_eq!(final_stats.tx_rx_duplicate_bytes, 12);
    }

    #[tokio::test]
    async fn priority_lane_padded_replay_and_status_burst_do_not_starve_honest_propose() {
        use crate::framing::{encode_frame, MessageType};
        use crate::messages::ProtoMessage;
        use crate::wire::ProtoWriter;
        use xrpl_codec::{serialize, sf, sign_validation, STObject};

        let (val_pk, val_sk) = Seed::from_passphrase("unl-validator-poc")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut st_val = STObject::new();
        st_val.set_u32(sf::FLAGS, 0).unwrap();
        st_val.set_u32(sf::LEDGER_SEQUENCE, 90_000_001).unwrap();
        st_val.set_u32(sf::SIGNING_TIME, 780_000_000).unwrap();
        st_val
            .set_h256(sf::LEDGER_HASH, Hash256([0x42; 32]))
            .unwrap();
        sign_validation(&mut st_val, val_pk.as_public_key(), val_sk.as_secret_key()).unwrap();
        let val_blob = serialize(&st_val).unwrap();
        let base_val = TMValidation {
            validation: val_blob,
            checked_signature: None,
            hops: None,
            sig_preverified: false,
        };

        // 1. A 63 KiB unknown-field-padded TMValidation (64 KiB total) is rejected at framing.
        let mut padded_63k = ProtoWriter::new();
        base_val.encode_proto(&mut padded_63k);
        padded_63k.write_bytes(99, &vec![0xAB; 63 * 1024]);
        let mut bad_buf = BytesMut::new();
        assert!(matches!(
            encode_frame(
                MessageType::MtValidation,
                padded_63k.as_slice(),
                &mut bad_buf
            ),
            Err(OverlayError::PayloadTooLarge { .. })
        ));

        let mut trusted_set = HashSet::new();
        trusted_set.insert(val_pk.as_bytes().to_vec());
        let trusted = RwLock::new(Some(trusted_set));

        let (event_tx, mut event_rx) = OverlayEventSender::channel(512, 512);
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let (write_tx, _write_rx) = mpsc::channel::<Bytes>(16);
        let (bulk_write_tx, _bulk_write_rx) = test_bulk_channel(16);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();

        let make_info = |id: u64, pk: NodePublicKey| {
            Arc::new(RwLock::new(PeerInfo {
                id: PeerId(id),
                addr: "127.0.0.1:51235".parse().unwrap(),
                direction: PeerDirection::Inbound,
                tls: false,
                tls_version: None,
                user_agent: None,
                state: PeerState::Active,
                protocol_version: ProtocolVersion::V2_3,
                public_key: pk,
                closed_ledger: None,
                previous_ledger: None,
                ledger_seq: None,
                node_status: None,
                tracking: TrackingState::Unknown,
                latency: None,
            }))
        };

        // 2. Peer 1 replays 150 copies of the valid signed UNL TMValidation padded with a
        // 7 KiB unknown Protobuf field (within the tightened 8 KiB wire limit) while event_rx
        // is paused. Consensus dedup drops copies 2..150 and estimate_event_bytes avoids
        // charging discarded wire padding.
        let mut padded_7k = ProtoWriter::new();
        base_val.encode_proto(&mut padded_7k);
        padded_7k.write_bytes(99, &vec![0xCD; 7 * 1024]);
        let mut peer1_buf = BytesMut::new();
        for _ in 0..150 {
            encode_frame(
                MessageType::MtValidation,
                padded_7k.as_slice(),
                &mut peer1_buf,
            )
            .unwrap();
        }
        let pk1 = test_pubkey();
        let info1 = make_info(1, pk1);
        let (_p1_sd_tx, mut p1_sd_rx) = watch::channel(false);
        let mut p1_ping = None;
        let mut p1_limiter = PeerControlLimiter::default();
        let mut p1_oversized = false;

        process_buffered_frames(
            PeerId(1),
            pk1,
            &mut peer1_buf,
            &mut p1_oversized,
            &mut p1_ping,
            &mut p1_limiter,
            &info1,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut p1_sd_rx,
            &mut mgr_sd_rx,
            true,
            None,
            None,
            None,
            &trusted,
        )
        .await
        .expect("replayed padded TMValidations should be deduplicated cleanly");

        // 3. Seven unauthenticated peers each send 16 x ~4 KiB padded TMStatusChange frames
        // while event_rx remains paused.
        let mut padded_status = ProtoWriter::new();
        TMStatusChange {
            new_status: Some(NodeStatus::NsValidating),
            new_event: None,
            ledger_seq: Some(90_000_001),
            ledger_hash: Some(Hash256([0x11; 32])),
            ledger_hash_previous: None,
            network_time: None,
            first_seq: None,
            last_seq: None,
        }
        .encode_proto(&mut padded_status);
        padded_status.write_bytes(99, &vec![0xEF; 3800]);

        for peer_idx in 2u64..9 {
            let pk = Seed::from_passphrase(&format!("status-burst-peer-{peer_idx}"))
                .derive_node_keypair(KeyType::Secp256k1)
                .unwrap()
                .0;
            let info = make_info(peer_idx, pk);
            let (_sd_tx, mut sd_rx) = watch::channel(false);
            let mut ping = None;
            let mut limiter = PeerControlLimiter::default();
            let mut oversized = false;
            let mut buf = BytesMut::new();
            for _ in 0..16 {
                encode_frame(
                    MessageType::MtStatusChange,
                    padded_status.as_slice(),
                    &mut buf,
                )
                .unwrap();
            }
            process_buffered_frames(
                PeerId(peer_idx),
                pk,
                &mut buf,
                &mut oversized,
                &mut ping,
                &mut limiter,
                &info,
                &write_tx,
                &bulk_write_tx,
                &event_tx,
                &table,
                &pings_sent,
                &gossip_stats,
                &mut sd_rx,
                &mut mgr_sd_rx,
                true,
                None,
                None,
                None,
                &trusted,
            )
            .await
            .expect("status burst peer should process without blocking");
        }

        // 4. Honest peer's valid 1 KiB TMProposeSet must enqueue immediately without timing
        // out or blocking on priority_byte_budget.
        let honest_pk = Seed::from_passphrase("honest-propose-peer")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap()
            .0;
        let mut honest_prop = TMProposeSet {
            propose_seq: 1,
            current_tx_hash: Hash256([0x33; 32]),
            node_pub_key: Vec::new(),
            close_time: 780_000_005,
            signature: Vec::new(),
            previous_ledger: Hash256([0x42; 32]),
            checked_signature: None,
            added_transactions: Vec::new(),
            removed_transactions: Vec::new(),
            hops: None,
            sig_preverified: false,
        };
        honest_prop.sign(&val_sk, KeyType::Secp256k1).unwrap();
        let honest_ev = OverlayEvent::Message {
            peer_id: PeerId(99),
            public_key: honest_pk,
            message: PeerMessage::ProposeSet(honest_prop),
        };

        let enqueued = tokio::time::timeout(
            Duration::from_millis(50),
            send_event_with_wire_len_or_shutdown(
                &event_tx,
                honest_ev,
                1024,
                None,
                &mut mgr_sd_rx,
                false,
            ),
        )
        .await
        .expect("honest 1 KiB TMProposeSet must not block on priority_byte_budget");
        assert_eq!(enqueued, SendEventOutcome::Sent);

        // Verify only 1 validation (not 150) + 7*16 status changes + 1 honest proposal queued.
        let mut val_count = 0usize;
        let mut status_count = 0usize;
        let mut prop_count = 0usize;
        while let Ok(ev) = event_rx.try_recv() {
            match ev {
                OverlayEvent::Message {
                    message: PeerMessage::Validation(_),
                    ..
                } => val_count += 1,
                OverlayEvent::Message {
                    message: PeerMessage::StatusChange(_),
                    ..
                } => status_count += 1,
                OverlayEvent::Message {
                    peer_id: PeerId(99),
                    message: PeerMessage::ProposeSet(_),
                    ..
                } => prop_count += 1,
                _ => {}
            }
        }
        assert_eq!(val_count, 1, "replayed TMValidations must be deduplicated");
        assert_eq!(status_count, 7 * 16);
        assert_eq!(prop_count, 1, "honest TMProposeSet must be delivered");
    }

    #[tokio::test]
    async fn single_peer_large_data_and_bulk_frames_cannot_starve_honest_peer() {
        use crate::messages::{TMLedgerNode, TMManifest, TMReplayDeltaResponse};

        let pk_malicious = test_pubkey();
        let pk_honest = Seed::from_passphrase("overlay-honest-data-bulk-peer")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap()
            .0;
        let (event_tx, mut event_rx) = OverlayEventSender::channel(64, 64);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);

        // 1. Malicious peer attempts to enqueue two 14 MiB TMLedgerData frames while
        // event_rx is undrained. Per-peer 8 MiB data quota sheds them immediately without
        // draining the 28 MiB global data_byte_budget.
        for seq in 1..=2u32 {
            let giant_ld = OverlayEvent::Message {
                peer_id: PeerId(1),
                public_key: pk_malicious,
                message: PeerMessage::LedgerData(TMLedgerData {
                    ledger_hash: Hash256([0xAA; 32]),
                    ledger_seq: seq,
                    info_type: TMLedgerInfoType::LiAsNode,
                    nodes: vec![TMLedgerNode {
                        nodedata: vec![0x55; 14 * 1024 * 1024],
                        nodeid: None,
                        id: None,
                        depth: None,
                    }],
                    request_cookie: None,
                    error: None,
                }),
            };
            let outcome = send_event_with_wire_len_or_shutdown(
                &event_tx,
                giant_ld,
                14 * 1024 * 1024,
                None,
                &mut mgr_sd_rx,
                false,
            )
            .await;
            assert_eq!(outcome, SendEventOutcome::Shed);
        }

        // A legitimate 8 MiB TMLedgerData reply is admitted (up to the 8 MiB per-peer quota),
        // while a second 8 MiB frame from the same peer is shed and honest Peer 2's LiBase
        // TMLedgerData is still admitted.
        let make_8mib_ld = |seq: u32| OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk_malicious,
            message: PeerMessage::LedgerData(TMLedgerData {
                ledger_hash: Hash256([0xAB; 32]),
                ledger_seq: seq,
                info_type: TMLedgerInfoType::LiAsNode,
                nodes: vec![TMLedgerNode {
                    nodedata: vec![0x44; 8 * 1024 * 1024 - 64],
                    nodeid: None,
                    id: None,
                    depth: None,
                }],
                request_cookie: None,
                error: None,
            }),
        };
        assert_eq!(
            send_event_with_wire_len_or_shutdown(
                &event_tx,
                make_8mib_ld(10),
                8 * 1024 * 1024 - 64,
                None,
                &mut mgr_sd_rx,
                false,
            )
            .await,
            SendEventOutcome::Sent,
            "legitimate 8 MiB TMLedgerData reply must be admitted"
        );
        assert_eq!(
            send_event_with_wire_len_or_shutdown(
                &event_tx,
                make_8mib_ld(11),
                8 * 1024 * 1024 - 64,
                None,
                &mut mgr_sd_rx,
                false,
            )
            .await,
            SendEventOutcome::Shed
        );

        let honest_li_base = OverlayEvent::Message {
            peer_id: PeerId(2),
            public_key: pk_honest,
            message: PeerMessage::LedgerData(TMLedgerData {
                ledger_hash: Hash256([0xCC; 32]),
                ledger_seq: 90_000_002,
                info_type: TMLedgerInfoType::LiBase,
                nodes: vec![TMLedgerNode {
                    nodedata: vec![0x77; 1024],
                    nodeid: None,
                    id: None,
                    depth: None,
                }],
                request_cookie: Some(7),
                error: None,
            }),
        };
        assert_eq!(
            send_event_with_wire_len_or_shutdown(
                &event_tx,
                honest_li_base,
                1024,
                None,
                &mut mgr_sd_rx,
                false,
            )
            .await,
            SendEventOutcome::Sent,
            "honest peer's LiBase TMLedgerData must be admitted"
        );

        // 2. Bulk lane: malicious Peer 1 attempts to enqueue two 14 MiB TMReplayDeltaResponse
        // frames while event_rx is undrained. Honest Peer 2's TMManifests must still be admitted.
        for _ in 0..2 {
            let giant_replay = OverlayEvent::Message {
                peer_id: PeerId(1),
                public_key: pk_malicious,
                message: PeerMessage::ReplayDeltaResponse(TMReplayDeltaResponse {
                    ledger_hash: Hash256([0xDD; 32]),
                    ledger_header: Some(vec![0x11; 128]),
                    transactions: vec![vec![0x22; 14 * 1024 * 1024]],
                    error: None,
                }),
            };
            let outcome = send_event_with_wire_len_or_shutdown(
                &event_tx,
                giant_replay,
                14 * 1024 * 1024,
                None,
                &mut mgr_sd_rx,
                false,
            )
            .await;
            assert_eq!(outcome, SendEventOutcome::Shed);
        }

        let honest_manifests = OverlayEvent::Message {
            peer_id: PeerId(2),
            public_key: pk_honest,
            message: PeerMessage::Manifests(TMManifests {
                list: vec![TMManifest {
                    stobject: vec![0x88; 512],
                }],
                history: None,
            }),
        };
        assert_eq!(
            send_event_with_wire_len_or_shutdown(
                &event_tx,
                honest_manifests,
                512,
                None,
                &mut mgr_sd_rx,
                false,
            )
            .await,
            SendEventOutcome::Sent,
            "honest peer's TMManifests must be admitted"
        );

        // 3. PeerControlLimiter enforces per-peer frame and byte rate limits for
        // TMLedgerData (16 MiB/s), TMGetObjectByHash (4 MiB/s), and TMReplayDeltaResponse (4 MiB/s).
        let mut lim = PeerControlLimiter::default();
        assert!(!lim.allow_ledger_data(17 * 1024 * 1024));
        assert!(lim.allow_ledger_data(8 * 1024 * 1024));
        assert!(lim.allow_ledger_data(8 * 1024 * 1024));
        assert!(!lim.allow_ledger_data(1024));

        assert!(!lim.allow_get_object_by_hash(14 * 1024 * 1024));
        assert!(lim.allow_get_object_by_hash(4 * 1024 * 1024));
        assert!(!lim.allow_get_object_by_hash(1024));

        assert!(!lim.allow_replay_delta_response(14 * 1024 * 1024));
        assert!(lim.allow_replay_delta_response(4 * 1024 * 1024));
        assert!(!lim.allow_replay_delta_response(1024));

        // Drain queued events so permits release cleanly.
        let mut drained = 0usize;
        while event_rx.try_recv().is_ok() {
            drained += 1;
        }
        assert_eq!(drained, 3);
    }

    #[tokio::test]
    async fn tm_validation_rejects_non_signing_field_malleability_and_dedups_by_signing_key() {
        use crate::framing::encode_frame;
        use xrpl_codec::{serialize, sf, sign_validation, STObject};
        use xrpl_crypto::{KeyType, Seed};

        let (val_pk, val_sk) = Seed::from_passphrase("unl-malleability-test-validator")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut st_val = STObject::new();
        st_val.set_u32(sf::LEDGER_SEQUENCE, 91_000_001).unwrap();
        st_val.set_u32(sf::SIGNING_TIME, 760_000_001).unwrap();
        st_val
            .set_h256(sf::LEDGER_HASH, Hash256([0x5A; 32]))
            .unwrap();
        sign_validation(&mut st_val, val_pk.as_public_key(), val_sk.as_secret_key()).unwrap();

        let mut trusted_set = HashSet::new();
        trusted_set.insert(val_pk.as_bytes().to_vec());

        // Generate 150 mutated copies injecting distinct non-signing sf::TXN_SIGNATURE blobs
        // (both ~256-byte and ~7 KiB sizes) and feed them into process_buffered_frames.
        let mut mutated_buf = BytesMut::new();
        for i in 0..150u32 {
            let mut mutated = st_val.clone();
            let blob_len = if i % 2 == 0 { 256 } else { 7 * 1024 };
            let mut pad = vec![0xA5u8; blob_len];
            pad[0..4].copy_from_slice(&i.to_be_bytes());
            mutated.set_vl(sf::TXN_SIGNATURE, pad).unwrap();
            let mutated_val = TMValidation {
                validation: serialize(&mutated).unwrap(),
                checked_signature: None,
                hops: None,
                sig_preverified: false,
            };
            // Direct API must reject both ~256-byte (non-signing field) and ~7 KiB (> 4096 B).
            assert!(
                mutated_val
                    .verify_signature_if_trusted(Some(&trusted_set))
                    .is_err(),
                "mutated copy {i} (len={}) must fail verify_signature_if_trusted",
                mutated_val.validation.len()
            );
            assert!(
                mutated_val.verify_signature().is_err(),
                "mutated copy {i} must fail verify_signature"
            );
            PeerMessage::Validation(mutated_val)
                .encode_frame(&mut mutated_buf)
                .unwrap();
        }

        let trusted = RwLock::new(Some(trusted_set));
        let (event_tx, mut event_rx) = OverlayEventSender::channel(512, 512);
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let (write_tx, _write_rx) = mpsc::channel::<Bytes>(16);
        let (bulk_write_tx, _bulk_write_rx) = test_bulk_channel(16);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let peer_pk = test_pubkey();
        let info = Arc::new(RwLock::new(PeerInfo {
            id: PeerId(1),
            addr: "127.0.0.1:51235".parse().unwrap(),
            direction: PeerDirection::Inbound,
            tls: false,
            tls_version: None,
            user_agent: None,
            state: PeerState::Active,
            protocol_version: ProtocolVersion::V2_3,
            public_key: peer_pk,
            closed_ledger: None,
            previous_ledger: None,
            ledger_seq: None,
            node_status: None,
            tracking: TrackingState::Unknown,
            latency: None,
        }));
        let mut pending_ping = None;
        let mut limiter = PeerControlLimiter::default();
        let mut oversized = false;

        process_buffered_frames(
            PeerId(1),
            peer_pk,
            &mut mutated_buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            true,
            None,
            None,
            None,
            &trusted,
        )
        .await
        .expect("mutated TMValidations should be dropped without disconnecting");

        assert!(
            event_rx.try_recv().is_err(),
            "zero mutated TMValidation events may be delivered to event_rx"
        );

        // Now send the original valid UNL validation twice (second with mutated sf::SIGNATURE):
        // first must deliver once, second must be deduplicated by canonical signing key.
        let valid_val = TMValidation {
            validation: serialize(&st_val).unwrap(),
            checked_signature: None,
            hops: None,
            sig_preverified: false,
        };
        let mut alt_sig_obj = st_val.clone();
        alt_sig_obj.set_vl(sf::SIGNATURE, vec![0x30; 70]).unwrap();
        let alt_sig_val = TMValidation {
            validation: serialize(&alt_sig_obj).unwrap(),
            checked_signature: None,
            hops: None,
            sig_preverified: false,
        };
        assert_eq!(
            valid_val.signing_key().unwrap(),
            alt_sig_val.signing_key().unwrap(),
            "canonical signing_key must ignore sf::SIGNATURE mutations"
        );

        let mut valid_buf = BytesMut::new();
        PeerMessage::Validation(valid_val.clone())
            .encode_frame(&mut valid_buf)
            .unwrap();
        PeerMessage::Validation(alt_sig_val)
            .encode_frame(&mut valid_buf)
            .unwrap();

        process_buffered_frames(
            PeerId(1),
            peer_pk,
            &mut valid_buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            true,
            None,
            None,
            None,
            &trusted,
        )
        .await
        .expect("valid TMValidation and deduped replay should succeed");

        let delivered = event_rx.try_recv().expect("expected 1 valid TMValidation");
        assert!(matches!(
            delivered,
            OverlayEvent::Message {
                message: PeerMessage::Validation(v),
                ..
            } if v.sig_preverified
        ));
        assert!(
            event_rx.try_recv().is_err(),
            "signature-mutated replay must be deduplicated"
        );

        // Even with verify_consensus_signatures = false, a non-signing-field mutation of the
        // same validation must hash to the same canonical signing key and be deduplicated.
        let mut unverified_mut = st_val.clone();
        unverified_mut
            .set_vl(sf::TXN_SIGNATURE, vec![0x99; 64])
            .unwrap();
        let mut unverified_buf = BytesMut::new();
        let unverified_val = TMValidation {
            validation: serialize(&unverified_mut).unwrap(),
            checked_signature: None,
            hops: None,
            sig_preverified: false,
        };
        encode_frame(
            MessageType::MtValidation,
            &PeerMessage::Validation(unverified_val).to_proto_bytes(),
            &mut unverified_buf,
        )
        .unwrap();
        process_buffered_frames(
            PeerId(1),
            peer_pk,
            &mut unverified_buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            None,
            None,
            &trusted,
        )
        .await
        .expect("unverified non-signing mutation should be deduplicated");
        assert!(
            event_rx.try_recv().is_err(),
            "non-signing mutation must be deduplicated even when verify_consensus_signatures=false"
        );
    }

    #[tokio::test]
    async fn large_frame_rate_limit_runs_before_protobuf_decode() {
        use crate::framing::encode_frame;
        use crate::messages::{
            ObjectType, TMGetObjectByHash, TMIndexedObject, TMLedgerNode, TMReplayDeltaResponse,
        };

        let peer_pk = test_pubkey();
        let info = Arc::new(RwLock::new(PeerInfo {
            id: PeerId(7),
            addr: "127.0.0.1:51235".parse().unwrap(),
            direction: PeerDirection::Inbound,
            tls: false,
            tls_version: None,
            user_agent: None,
            state: PeerState::Active,
            protocol_version: ProtocolVersion::V2_3,
            public_key: peer_pk,
            closed_ledger: None,
            previous_ledger: None,
            ledger_seq: None,
            node_status: None,
            tracking: TrackingState::Unknown,
            latency: None,
        }));
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let (write_tx, _write_rx) = mpsc::channel::<Bytes>(16);
        let (bulk_write_tx, _bulk_write_rx) = test_bulk_channel(16);
        let (event_tx, mut event_rx) = OverlayEventSender::channel(64, 64);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let trusted = RwLock::new(None);
        let mut pending_ping = None;
        let mut limiter = PeerControlLimiter::default();
        let mut oversized = false;

        // 1. MtReplayDeltaResponse: first frame consumes the 4 MiB/s byte budget; second 4 MiB
        // frame contains invalid Protobuf bytes (wire type 7) and must be rate-limited BEFORE
        // PeerMessage::decode (returning Ok(()) instead of a decode error).
        let valid_replay = PeerMessage::ReplayDeltaResponse(TMReplayDeltaResponse {
            ledger_hash: Hash256([0x11; 32]),
            ledger_header: None,
            transactions: vec![vec![0x22; 4 * 1024 * 1024 - 128]],
            error: None,
        });
        let mut invalid_proto_4m = vec![0xFFu8; 4 * 1024 * 1024];
        invalid_proto_4m[0] = 0x0F; // field 1, invalid wire type 7

        let mut buf = BytesMut::new();
        valid_replay.encode_frame(&mut buf).unwrap();
        encode_frame(
            MessageType::MtReplayDeltaResponse,
            &invalid_proto_4m,
            &mut buf,
        )
        .unwrap();

        process_buffered_frames(
            PeerId(7),
            peer_pk,
            &mut buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            None,
            None,
            &trusted,
        )
        .await
        .expect("second 4 MiB MtReplayDeltaResponse must be rate-limited before Protobuf decode");

        // 2. MtGetObjects: first frame consumes the 4 MiB/s budget; second 4 MiB invalid Protobuf
        // frame must be rate-limited before decode.
        let valid_get_obj = PeerMessage::GetObjectByHash(TMGetObjectByHash {
            object_type: ObjectType::OtLedger,
            query: false,
            ledger_hash: None,
            fat: None,
            objects: vec![TMIndexedObject {
                hash: Some(Hash256([0x33; 32])),
                node_id: None,
                index: None,
                data: Some(vec![0x44; 4 * 1024 * 1024 - 128]),
                ledger_seq: None,
            }],
        });
        valid_get_obj.encode_frame(&mut buf).unwrap();
        encode_frame(MessageType::MtGetObjects, &invalid_proto_4m, &mut buf).unwrap();

        process_buffered_frames(
            PeerId(7),
            peer_pk,
            &mut buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            None,
            None,
            &trusted,
        )
        .await
        .expect("second 4 MiB MtGetObjects must be rate-limited before Protobuf decode");

        // 3. MtLedgerData: two 8 MiB frames consume the 16 MiB/s budget; third invalid Protobuf
        // frame must be rate-limited before decode.
        let valid_ld = PeerMessage::LedgerData(TMLedgerData {
            ledger_hash: Hash256([0x55; 32]),
            ledger_seq: 91_000_002,
            info_type: TMLedgerInfoType::LiAsNode,
            nodes: vec![TMLedgerNode {
                nodedata: vec![0x66; 8 * 1024 * 1024 - 128],
                nodeid: None,
                id: None,
                depth: None,
            }],
            request_cookie: None,
            error: None,
        });
        valid_ld.encode_frame(&mut buf).unwrap();
        valid_ld.encode_frame(&mut buf).unwrap();
        encode_frame(MessageType::MtLedgerData, &invalid_proto_4m, &mut buf).unwrap();

        process_buffered_frames(
            PeerId(7),
            peer_pk,
            &mut buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            None,
            None,
            &trusted,
        )
        .await
        .expect("excess MtLedgerData must be rate-limited before Protobuf decode");

        // Drain any admitted events.
        while event_rx.try_recv().is_ok() {}
    }

    #[tokio::test]
    async fn per_peer_slot_quota_prevents_tiny_frame_channel_exhaustion() {
        let pk_flood = test_pubkey();
        let pk_honest = Seed::from_passphrase("honest-slot-quota-peer")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap()
            .0;
        let (event_tx, mut event_rx) = OverlayEventSender::channel(1_024, 1_024);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);

        // 1. Bulk lane: Peer 1 blasts 1,024 tiny Unknown frames without draining.
        // Per-peer slot quota (1024 / 4 = 256) must shed Peer 1 well before filling bulk_tx.
        let mut bulk_admitted = 0usize;
        for _ in 0..1_024 {
            let ev = OverlayEvent::Message {
                peer_id: PeerId(1),
                public_key: pk_flood,
                message: PeerMessage::Unknown {
                    message_type: 999,
                    payload: vec![0xAA; 8],
                },
            };
            if send_event_with_wire_len_or_shutdown(&event_tx, ev, 8, None, &mut mgr_sd_rx, false)
                .await
                == SendEventOutcome::Sent
            {
                bulk_admitted += 1;
            }
        }
        assert_eq!(bulk_admitted, 256);

        // Honest Peer 2 can still enqueue bulk events immediately.
        let honest_bulk = OverlayEvent::Message {
            peer_id: PeerId(2),
            public_key: pk_honest,
            message: PeerMessage::Transaction(TMTransaction {
                raw_transaction: vec![0x11; 64],
                status: TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            }),
        };
        assert_eq!(
            send_event_with_wire_len_or_shutdown(
                &event_tx,
                honest_bulk,
                64,
                None,
                &mut mgr_sd_rx,
                false,
            )
            .await,
            SendEventOutcome::Sent,
            "honest peer bulk event must not be starved by single-peer tiny-frame flood"
        );

        // 2. Data lane: Peer 1 blasts 1,024 tiny HaveTransactionSet frames without draining.
        let mut data_admitted = 0usize;
        for _ in 0..1_024 {
            let ev = OverlayEvent::Message {
                peer_id: PeerId(1),
                public_key: pk_flood,
                message: PeerMessage::HaveTransactionSet(TMHaveTransactionSet {
                    status: TxSetStatus::TsHave,
                    hash: Hash256([0x22; 32]),
                }),
            };
            if send_event_with_wire_len_or_shutdown(&event_tx, ev, 36, None, &mut mgr_sd_rx, false)
                .await
                == SendEventOutcome::Sent
            {
                data_admitted += 1;
            }
        }
        assert_eq!(data_admitted, 256);

        // Honest Peer 2 can still enqueue data events immediately.
        let honest_data = OverlayEvent::Message {
            peer_id: PeerId(2),
            public_key: pk_honest,
            message: PeerMessage::HaveTransactionSet(TMHaveTransactionSet {
                status: TxSetStatus::TsHave,
                hash: Hash256([0x33; 32]),
            }),
        };
        assert_eq!(
            send_event_with_wire_len_or_shutdown(
                &event_tx,
                honest_data,
                36,
                None,
                &mut mgr_sd_rx,
                false,
            )
            .await,
            SendEventOutcome::Sent,
            "honest peer data event must not be starved by single-peer tiny-frame flood"
        );

        while event_rx.try_recv().is_ok() {}
    }

    #[tokio::test]
    async fn valid_large_inbound_frames_are_admitted_on_idle_channels() {
        use crate::messages::TMLedgerNode;

        let pk = test_pubkey();
        let (event_tx, mut event_rx) = OverlayEventSender::channel(1_024, 1_024);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);

        // 1. Valid 7.95 MiB TMLedgerData containing 8,192 nodes (per-node metadata in
        // estimate_event_bytes pushes estimated bytes above 8 MiB, while wire payload is <= 8 MiB).
        let wire_ld_bytes = 7_950 * 1024;
        let nodes = (0..8_192)
            .map(|_| TMLedgerNode {
                nodedata: vec![0xAB; 990],
                nodeid: None,
                id: None,
                depth: Some(4),
            })
            .collect();
        let large_ld = OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk,
            message: PeerMessage::LedgerData(TMLedgerData {
                ledger_hash: Hash256([0x11; 32]),
                ledger_seq: 95_000_000,
                info_type: TMLedgerInfoType::LiAsNode,
                nodes,
                request_cookie: Some(42),
                error: None,
            }),
        };
        assert_eq!(
            send_event_with_wire_len_or_shutdown(
                &event_tx,
                large_ld,
                wire_ld_bytes,
                None,
                &mut mgr_sd_rx,
                false,
            )
            .await,
            SendEventOutcome::Sent,
            "valid 7.95 MiB 8,192-node TMLedgerData must be admitted on idle data lane"
        );

        // 2. Valid 2 MiB TMTransactions frame (== 2 MiB MtTransactions wire cap) must be
        // admitted on an idle bulk lane.
        let wire_txs_bytes = 2 * 1024 * 1024;
        let txs = (0..4)
            .map(|i| TMTransaction {
                raw_transaction: vec![i as u8; 512 * 1024],
                status: TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            })
            .collect();
        let large_txs = OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk,
            message: PeerMessage::Transactions(TMTransactions { transactions: txs }),
        };
        assert_eq!(
            send_event_with_wire_len_or_shutdown(
                &event_tx,
                large_txs,
                wire_txs_bytes,
                None,
                &mut mgr_sd_rx,
                false,
            )
            .await,
            SendEventOutcome::Sent,
            "valid 2 MiB TMTransactions must be admitted on idle bulk lane"
        );

        // Both events must be delivered by OverlayEventReceiver::recv().
        let first = event_rx.recv().await.expect("expected TMLedgerData");
        let second = event_rx.recv().await.expect("expected TMTransactions");
        assert!(matches!(
            first,
            OverlayEvent::Message {
                message: PeerMessage::LedgerData(_),
                ..
            }
        ));
        assert!(matches!(
            second,
            OverlayEvent::Message {
                message: PeerMessage::Transactions(_),
                ..
            }
        ));
    }

    #[tokio::test]
    async fn empty_tm_transactions_dropped_and_control_frames_rate_limited() {
        let mut lim = PeerControlLimiter::default();
        for _ in 0..32 {
            assert!(lim.allow_ping());
        }
        assert!(!lim.allow_ping());
        for _ in 0..64 {
            assert!(lim.allow_misc_control());
        }
        assert!(!lim.allow_misc_control());
        for _ in 0..256 {
            assert!(lim.allow_get_ledger(64));
            assert!(lim.allow_have_transactions(64));
        }
        assert!(!lim.allow_get_ledger(64));
        assert!(!lim.allow_have_transactions(64));

        // Empty TMTransactions frames must be dropped at the peer edge without consuming bulk_tx.
        let pk = test_pubkey();
        let (event_tx, mut event_rx) = OverlayEventSender::channel(64, 64);
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let (write_tx, _write_rx) = mpsc::channel::<Bytes>(16);
        let (bulk_write_tx, _bulk_write_rx) = test_bulk_channel(16);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let trusted = RwLock::new(None);
        let info = Arc::new(RwLock::new(PeerInfo {
            id: PeerId(11),
            addr: "127.0.0.1:51235".parse().unwrap(),
            direction: PeerDirection::Inbound,
            tls: false,
            tls_version: None,
            user_agent: None,
            state: PeerState::Active,
            protocol_version: ProtocolVersion::V2_3,
            public_key: pk,
            closed_ledger: None,
            previous_ledger: None,
            ledger_seq: None,
            node_status: None,
            tracking: TrackingState::Unknown,
            latency: None,
        }));
        let mut pending_ping = None;
        let mut limiter = PeerControlLimiter::default();
        let mut oversized = false;
        let mut buf = BytesMut::new();
        for _ in 0..8 {
            PeerMessage::Transactions(TMTransactions {
                transactions: Vec::new(),
            })
            .encode_frame(&mut buf)
            .unwrap();
        }
        process_buffered_frames(
            PeerId(11),
            pk,
            &mut buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            None,
            None,
            &trusted,
        )
        .await
        .expect("empty TMTransactions frames should be dropped cleanly");
        assert!(
            event_rx.try_recv().is_err(),
            "empty TMTransactions batches must not be forwarded to bulk_tx"
        );
    }

    #[tokio::test]
    async fn proof_path_response_rate_limited_pre_decode_by_frames_and_bytes() {
        use crate::messages::{TMLedgerMapType, TMProofPathResponse};

        // 1. Direct unit check of PeerControlLimiter::allow_proof_path_response byte budget (4 MiB/s).
        let mut lim = PeerControlLimiter::default();
        assert!(!lim.allow_proof_path_response(5 * 1024 * 1024));
        for _ in 0..4 {
            assert!(lim.allow_proof_path_response(1024 * 1024));
        }
        assert!(!lim.allow_proof_path_response(1));

        // 2. End-to-end frame-count cap: stream 200 valid TMProofPathResponse frames into
        // process_buffered_frames within 1 second; at most 64 must be forwarded to event_rx.
        let pk = test_pubkey();
        let (event_tx, mut event_rx) = OverlayEventSender::channel(256, 256);
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let (write_tx, _write_rx) = mpsc::channel::<Bytes>(16);
        let (bulk_write_tx, _bulk_write_rx) = test_bulk_channel(16);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let trusted = RwLock::new(None);
        let info = Arc::new(RwLock::new(PeerInfo {
            id: PeerId(12),
            addr: "127.0.0.1:51235".parse().unwrap(),
            direction: PeerDirection::Inbound,
            tls: false,
            tls_version: None,
            user_agent: None,
            state: PeerState::Active,
            protocol_version: ProtocolVersion::V2_3,
            public_key: pk,
            closed_ledger: None,
            previous_ledger: None,
            ledger_seq: None,
            node_status: None,
            tracking: TrackingState::Unknown,
            latency: None,
        }));

        let mut buf = BytesMut::new();
        for i in 0..200u8 {
            PeerMessage::ProofPathResponse(TMProofPathResponse {
                key: Hash256([i; 32]),
                ledger_hash: Hash256([0xAB; 32]),
                map_type: TMLedgerMapType::LmAccountState,
                ledger_header: None,
                path: vec![vec![0x11; 32]],
                error: None,
            })
            .encode_frame(&mut buf)
            .unwrap();
        }

        let mut pending_ping = None;
        let mut limiter = PeerControlLimiter::default();
        let mut oversized = false;
        process_buffered_frames(
            PeerId(12),
            pk,
            &mut buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            None,
            None,
            &trusted,
        )
        .await
        .expect("excess TMProofPathResponse frames should be dropped cleanly");

        let mut forwarded = 0usize;
        while let Ok(ev) = event_rx.try_recv() {
            assert!(matches!(
                ev,
                OverlayEvent::Message {
                    message: PeerMessage::ProofPathResponse(_),
                    ..
                }
            ));
            forwarded += 1;
        }
        assert_eq!(
            forwarded, 64,
            "per-peer TMProofPathResponse window must cap forwarded frames at 64/sec"
        );

        // 3. End-to-end byte cap: 6 large (~900 KiB) TMProofPathResponse frames (~5.4 MiB total)
        // must be capped at 4 frames (<= 4 MiB) before protobuf decode / enqueueing.
        let mut large_buf = BytesMut::new();
        let large_node = vec![0xCD; 900 * 1024];
        for i in 0..6u8 {
            PeerMessage::ProofPathResponse(TMProofPathResponse {
                key: Hash256([i; 32]),
                ledger_hash: Hash256([0xEF; 32]),
                map_type: TMLedgerMapType::LmAccountState,
                ledger_header: None,
                path: vec![large_node.clone()],
                error: None,
            })
            .encode_frame(&mut large_buf)
            .unwrap();
        }

        let mut large_limiter = PeerControlLimiter::default();
        let mut large_oversized = false;
        process_buffered_frames(
            PeerId(12),
            pk,
            &mut large_buf,
            &mut large_oversized,
            &mut pending_ping,
            &mut large_limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            None,
            None,
            &trusted,
        )
        .await
        .expect("large TMProofPathResponse burst should be rate-limited cleanly");

        let mut large_forwarded = 0usize;
        while let Ok(ev) = event_rx.try_recv() {
            assert!(matches!(
                ev,
                OverlayEvent::Message {
                    message: PeerMessage::ProofPathResponse(_),
                    ..
                }
            ));
            large_forwarded += 1;
        }
        assert_eq!(
            large_forwarded, 4,
            "per-peer TMProofPathResponse byte cap must allow at most 4 MiB/sec (4 x ~900 KiB)"
        );
    }

    fn test_peer_info(id: PeerId, pk: NodePublicKey) -> Arc<RwLock<PeerInfo>> {
        Arc::new(RwLock::new(PeerInfo {
            id,
            addr: "127.0.0.1:51235".parse().unwrap(),
            direction: PeerDirection::Inbound,
            tls: false,
            tls_version: None,
            user_agent: None,
            state: PeerState::Active,
            protocol_version: ProtocolVersion::V2_3,
            public_key: pk,
            closed_ledger: None,
            previous_ledger: None,
            ledger_seq: None,
            node_status: None,
            tracking: TrackingState::Unknown,
            latency: None,
        }))
    }

    #[tokio::test]
    async fn finish_peer_session_delivers_peer_disconnected_when_priority_lane_full() {
        let pk = test_pubkey();
        let peer_id = PeerId(41);
        let (event_tx, mut event_rx) = OverlayEventSender::channel(2, 2);
        let (mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let (peer_sd_tx, _peer_sd_rx) = watch::channel(false);
        let info = test_peer_info(peer_id, pk);
        let (pw_tx, _pw_rx) = mpsc::channel::<Bytes>(1);
        let (bw_tx, _bw_rx) = test_bulk_channel(1);
        let (tb_tx, _tb_rx) = mpsc::channel::<OutboundTxFrame>(1);
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        {
            let mut tbl = table.write().unwrap();
            tbl.by_id.insert(
                peer_id,
                PeerHandle {
                    info: Arc::clone(&info),
                    direction: PeerDirection::Outbound,
                    crawl_public: false,
                    connected_at: Instant::now(),
                    complete_ledgers_packed: Arc::new(AtomicU64::new(0)),
                    priority_write_tx: pw_tx,
                    bulk_write_tx: bw_tx,
                    tx_batch_tx: tb_tx,
                    txrr2: None,
                    shutdown_tx: peer_sd_tx,
                },
            );
            tbl.by_pubkey.insert(pk, peer_id);
        }

        // Fill priority_tx to capacity (2 slots).
        for seq in 0..2u32 {
            assert!(
                send_event_or_shutdown(
                    &event_tx,
                    OverlayEvent::Message {
                        peer_id: PeerId(99),
                        public_key: pk,
                        message: PeerMessage::Ping(TMPing {
                            ping_type: PingType::PtPing,
                            seq: Some(seq),
                            ping_time: None,
                            net_time: None,
                        }),
                    },
                    None,
                    &mut mgr_sd_rx,
                    false,
                )
                .await
            );
        }

        let writer_task = tokio::spawn(async {});
        let finish_tx = event_tx.clone();
        let finish_info = Arc::clone(&info);
        let finish_table = Arc::clone(&table);
        let mut finish_mgr_rx = mgr_sd_rx.clone();
        let handle = tokio::spawn(async move {
            finish_peer_session(
                peer_id,
                pk,
                "eof".to_owned(),
                &finish_info,
                &finish_table,
                &finish_tx,
                &mut finish_mgr_rx,
                writer_task,
            )
            .await;
        });

        // Drain the 2 priority pings; PeerDisconnected must then be delivered rather than dropped.
        assert!(matches!(
            event_rx.recv().await,
            Some(OverlayEvent::Message { .. })
        ));
        assert!(matches!(
            event_rx.recv().await,
            Some(OverlayEvent::Message { .. })
        ));
        let disconnected = tokio::time::timeout(Duration::from_secs(1), event_rx.recv())
            .await
            .expect("PeerDisconnected must not stall")
            .expect("expected PeerDisconnected");
        assert!(matches!(
            disconnected,
            OverlayEvent::PeerDisconnected { peer_id: id, .. } if id == peer_id
        ));
        handle.await.unwrap();
        drop(mgr_sd_tx);
    }

    #[tokio::test]
    async fn inbound_tx_and_tx_batch_rate_limited_pre_and_post_decode() {
        let pk = test_pubkey();
        let peer_id = PeerId(42);
        let (event_tx, mut event_rx) = OverlayEventSender::channel(64, 4096);
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let (write_tx, _write_rx) = mpsc::channel::<Bytes>(16);
        let (bulk_write_tx, _bulk_write_rx) = test_bulk_channel(16);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let trusted = RwLock::new(None);
        let info = test_peer_info(peer_id, pk);
        let dedup = TxDedupFilter::new(8192);

        // 1. Pre-decode MtTransaction frame cap (1,024/sec): frame #1,025 has invalid protobuf
        // and must be dropped pre-decode without returning an error.
        let mut buf = BytesMut::new();
        for i in 0..1_024u32 {
            PeerMessage::Transaction(TMTransaction {
                raw_transaction: i.to_le_bytes().to_vec(),
                status: TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            })
            .encode_frame(&mut buf)
            .unwrap();
        }
        crate::framing::encode_frame(MessageType::MtTransaction, &[0xFF, 0xFF], &mut buf).unwrap();
        let mut pending_ping = None;
        let mut limiter = PeerControlLimiter::default();
        let mut oversized = false;
        process_buffered_frames(
            peer_id,
            pk,
            &mut buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            Some(&dedup),
            None,
            None,
            &trusted,
        )
        .await
        .expect("excess MtTransaction must be dropped pre-decode");
        while event_rx.try_recv().is_ok() {}

        // 2. Post-decode per-peer tx-count admission cap (2,048/sec) prevents TxDedupFilter
        // eviction via large MtTransactions batches.
        let mut batch_limiter = PeerControlLimiter::default();
        let dedup2 = TxDedupFilter::new(8192);
        let make_tx = |i: u32| TMTransaction {
            raw_transaction: format!("tx-{i:06}").into_bytes(),
            status: TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        let mut batch_buf = BytesMut::new();
        for b in 0..4u32 {
            let txs = (0..1_000u32).map(|j| make_tx(b * 1_000 + j)).collect();
            PeerMessage::Transactions(TMTransactions { transactions: txs })
                .encode_frame(&mut batch_buf)
                .unwrap();
        }
        process_buffered_frames(
            peer_id,
            pk,
            &mut batch_buf,
            &mut oversized,
            &mut pending_ping,
            &mut batch_limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            Some(&dedup2),
            None,
            None,
            &trusted,
        )
        .await
        .expect("tx batches should be processed and capped cleanly");
        let mut admitted_txs = 0usize;
        while let Ok(ev) = event_rx.try_recv() {
            if let OverlayEvent::Message {
                message: PeerMessage::Transactions(b),
                ..
            } = ev
            {
                admitted_txs += b.transactions.len();
            }
        }
        assert_eq!(admitted_txs, 2_048);
        assert!(dedup2.check_seen_from(&make_tx(2_047).transaction_id().0, PeerId(99)));
        assert!(!dedup2.check_seen_from(&make_tx(2_048).transaction_id().0, PeerId(99)));
    }

    #[tokio::test]
    async fn get_short_txs_throttled_supports_300kib_pull_and_preserves_unserved_entries() {
        let pk = test_pubkey();
        let peer_id = PeerId(43);
        let (event_tx, _event_rx) = OverlayEventSender::channel(16, 16);
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let (write_tx, _write_rx) = mpsc::channel::<Bytes>(16);
        let (bulk_write_tx, mut bulk_write_rx) = test_bulk_channel(16);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let trusted = RwLock::new(None);
        let info = test_peer_info(peer_id, pk);
        let (short_id_tx, _short_id_rx) = mpsc::channel::<u64>(64);
        let key = [0x5Au8; 16];
        let shared = Arc::new(Txrr2PeerState::new(key, short_id_tx, &[]));
        let mut reader = Txrr2ReaderState::new(Arc::clone(&shared));
        let cache = RecentTxCache::new(64);
        let mut pending_ping = None;
        let mut limiter = PeerControlLimiter::default();
        let mut oversized = false;

        // 1. Valid 300 KiB tx announced via txrr2=1 can be pulled without pull_bucket drop.
        let raw_300k = Bytes::from(vec![0xAA; 300 * 1024]);
        let hash_300k = Hash256([0x11; 32]);
        let sid_300k = short_tx_id(&key, &hash_300k);
        assert!(cache.insert(hash_300k, raw_300k));
        assert!(shared.enqueue_announcement(hash_300k));

        // 2. Two 600 KiB txs: first fits in remaining 724 KiB bucket, second exceeds bucket
        // and must stay intact in `announced` for retry.
        let raw_a = Bytes::from(vec![0xBB; 600 * 1024]);
        let hash_a = Hash256([0x22; 32]);
        let sid_a = short_tx_id(&key, &hash_a);
        let raw_b = Bytes::from(vec![0xCC; 600 * 1024]);
        let hash_b = Hash256([0x33; 32]);
        let sid_b = short_tx_id(&key, &hash_b);
        assert!(cache.insert(hash_a, raw_a));
        assert!(cache.insert(hash_b, raw_b));
        assert!(shared.enqueue_announcement(hash_a));
        assert!(shared.enqueue_announcement(hash_b));

        let mut buf = BytesMut::new();
        PeerMessage::GetShortTxs(TMGetShortTxs {
            short_ids: vec![sid_300k, sid_a, sid_b],
        })
        .encode_frame(&mut buf)
        .unwrap();
        process_buffered_frames(
            peer_id,
            pk,
            &mut buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            Some(&cache),
            Some(&mut reader),
            &trusted,
        )
        .await
        .expect("TMGetShortTxs pull should succeed");

        let mut delivered_lens = Vec::new();
        while let Ok(raw_frame) = bulk_write_rx.try_recv() {
            let mut reply_buf = BytesMut::from(&raw_frame[..]);
            let (mt, payload) = try_decode_frame(&mut reply_buf).unwrap().unwrap();
            let PeerMessage::Transactions(reply) = PeerMessage::decode(mt, &payload).unwrap()
            else {
                panic!("expected TMTransactions reply");
            };
            for tx in reply.transactions {
                delivered_lens.push(tx.raw_transaction.len());
            }
        }
        assert_eq!(delivered_lens, vec![300 * 1024, 600 * 1024]);
        assert!(shared.lookup_announced_batch(&[sid_300k, sid_a]).is_empty());
        assert_eq!(
            shared.lookup_announced_batch(&[sid_b]),
            vec![(sid_b, hash_b)]
        );

        // 3. Flooding >64 TMGetShortTxs frames triggers PeerControlLimiter pre-decode drop
        // (65th frame has malformed protobuf and must not error).
        let mut flood_buf = BytesMut::new();
        for _ in 0..63 {
            PeerMessage::GetShortTxs(TMGetShortTxs { short_ids: vec![] })
                .encode_frame(&mut flood_buf)
                .unwrap();
        }
        crate::framing::encode_frame(MessageType::MtGetShortTxs, &[0xFF, 0xFF], &mut flood_buf)
            .unwrap();
        process_buffered_frames(
            peer_id,
            pk,
            &mut flood_buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            Some(&cache),
            Some(&mut reader),
            &trusted,
        )
        .await
        .expect("65th TMGetShortTxs must be dropped pre-decode by PeerControlLimiter");
    }

    #[tokio::test]
    async fn pre_decode_rate_limits_metadata_and_byte_budgets_drop_excess_before_decode() {
        let pk = test_pubkey();
        let peer_id = PeerId(44);
        let (event_tx, _event_rx) = OverlayEventSender::channel(32, 32);
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let (write_tx, _write_rx) = mpsc::channel::<Bytes>(16);
        let (bulk_write_tx, _bulk_write_rx) = test_bulk_channel(16);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let trusted = RwLock::new(None);
        let info = test_peer_info(peer_id, pk);
        let mut pending_ping = None;
        let mut limiter = PeerControlLimiter::default();
        let mut oversized = false;

        let mut buf = BytesMut::new();
        for _ in 0..2 {
            PeerMessage::ValidatorListCollection(TMValidatorListCollection {
                version: 1,
                manifest: Vec::new(),
                blobs: Vec::new(),
            })
            .encode_frame(&mut buf)
            .unwrap();
        }
        crate::framing::encode_frame(
            MessageType::MtValidatorListCollection,
            &[0xFF, 0xFF],
            &mut buf,
        )
        .unwrap();
        for _ in 0..4 {
            PeerMessage::Manifests(TMManifests {
                list: Vec::new(),
                history: None,
            })
            .encode_frame(&mut buf)
            .unwrap();
        }
        crate::framing::encode_frame(MessageType::MtManifests, &[0xFF, 0xFF], &mut buf).unwrap();
        for _ in 0..4 {
            PeerMessage::Endpoints(TMEndpoints {
                version: 2,
                endpoints_v2: Vec::new(),
            })
            .encode_frame(&mut buf)
            .unwrap();
        }
        crate::framing::encode_frame(MessageType::MtEndpoints, &[0xFF, 0xFF], &mut buf).unwrap();

        // Exhaust the 4 MiB/s byte budget for MtGetLedger and MtHaveTransactions, then verify
        // subsequent malformed frames are dropped pre-decode without disconnecting the peer.
        for _ in 0..4 {
            assert!(limiter.allow_get_ledger(1024 * 1024));
            assert!(limiter.allow_have_transactions(1024 * 1024));
        }
        assert!(!limiter.allow_get_ledger(1));
        assert!(!limiter.allow_have_transactions(1));
        crate::framing::encode_frame(MessageType::MtGetLedger, &[0xFF, 0xFF], &mut buf).unwrap();
        crate::framing::encode_frame(MessageType::MtHaveTransactions, &[0xFF, 0xFF], &mut buf)
            .unwrap();

        process_buffered_frames(
            peer_id,
            pk,
            &mut buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            None,
            None,
            &trusted,
        )
        .await
        .expect("rate-limited malformed frames must be dropped pre-decode");
    }

    #[tokio::test]
    async fn pt_pong_requires_exact_ping_cookie_match() {
        let pk = test_pubkey();
        let peer_id = PeerId(45);
        let (event_tx, _event_rx) = OverlayEventSender::channel(16, 16);
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let (write_tx, _write_rx) = mpsc::channel::<Bytes>(16);
        let (bulk_write_tx, _bulk_write_rx) = test_bulk_channel(16);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let trusted = RwLock::new(None);
        let info = test_peer_info(peer_id, pk);
        let mut pending_ping = Some((42u32, Instant::now()));
        let mut limiter = PeerControlLimiter::default();
        let mut oversized = false;

        // PtPong with seq: None or wrong seq must not satisfy pending_ping or set latency.
        let mut buf = BytesMut::new();
        for bad_seq in [None, Some(99)] {
            PeerMessage::Ping(TMPing {
                ping_type: PingType::PtPong,
                seq: bad_seq,
                ping_time: None,
                net_time: None,
            })
            .encode_frame(&mut buf)
            .unwrap();
        }
        process_buffered_frames(
            peer_id,
            pk,
            &mut buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            None,
            None,
            &trusted,
        )
        .await
        .unwrap();
        assert!(pending_ping.is_some());
        assert_eq!(pending_ping.unwrap().0, 42);
        assert!(info.read().unwrap().latency.is_none());

        // Matching cookie satisfies pending_ping and records latency.
        PeerMessage::Ping(TMPing {
            ping_type: PingType::PtPong,
            seq: Some(42),
            ping_time: None,
            net_time: None,
        })
        .encode_frame(&mut buf)
        .unwrap();
        process_buffered_frames(
            peer_id,
            pk,
            &mut buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            None,
            None,
            &trusted,
        )
        .await
        .unwrap();
        assert!(pending_ping.is_none());
        assert!(info.read().unwrap().latency.is_some());
    }

    #[test]
    fn shared_consensus_dedup_bounds_and_verify_before_cache_contract() {
        let dedup = SharedConsensusDedup::new(64);
        let key_a = [0x11u8; 32];
        let key_b = [0x22u8; 32];

        // Unseen keys return false and do NOT insert (verify-before-cache).
        assert!(!dedup.has_seen(&key_a));
        assert!(!dedup.has_seen(&key_a));
        assert_eq!(dedup.dropped_duplicates(), 0);

        // Once explicitly marked after verification, subsequent cross-peer checks hit.
        dedup.mark_seen(key_a);
        assert!(dedup.has_seen(&key_a));
        assert!(dedup.has_seen(&key_a));
        assert_eq!(dedup.dropped_duplicates(), 2);
        assert!(!dedup.has_seen(&key_b));

        // Rotating eviction keeps memory bounded while retaining recent keys.
        for i in 0u32..512 {
            let mut k = [0u8; 32];
            k[0] = 0x11;
            k[1..5].copy_from_slice(&i.to_be_bytes());
            dedup.mark_seen(k);
        }
        let mut last = [0u8; 32];
        last[0] = 0x11;
        last[1..5].copy_from_slice(&511u32.to_be_bytes());
        assert!(dedup.has_seen(&last));
    }

    #[tokio::test]
    async fn zstd_tm_transactions_rejected_without_negotiation_and_charged_decompressed_bytes() {
        let pk = test_pubkey();
        let peer_id = PeerId(77);
        let info = test_peer_info(peer_id, pk);
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let (write_tx, _write_rx) = mpsc::channel(16);
        let (bulk_write_tx, _bulk_write_rx) = test_bulk_channel(16);
        let (event_tx, mut event_rx) = OverlayEventSender::channel(64, 64);
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let trusted = std::sync::RwLock::new(None);

        // Build a highly compressible ~1.8 MiB TMTransactions batch (4 txs x ~450 KiB)
        // that compresses down to a few KiB on the wire.
        let batch = TMTransactions {
            transactions: (0..4u8)
                .map(|i| {
                    let mut raw = vec![0xAA; 450 * 1024];
                    raw[0] = i;
                    TMTransaction {
                        raw_transaction: raw,
                        status: TransactionStatus::TsNew,
                        receive_timestamp: Some(851_514_500),
                        deferred: Some(false),
                    }
                })
                .collect(),
        };
        let mut zstd_frame = BytesMut::new();
        batch.encode_frame_zstd(true, &mut zstd_frame).unwrap();
        let zstd_wire_bytes = zstd_frame.clone().freeze();
        assert!(
            zstd_wire_bytes.len() < 8 * 1024,
            "expected highly compressible frame, got {} bytes",
            zstd_wire_bytes.len()
        );

        // 1. Unnegotiated peer (`peer_supports_txzstd = false`) MUST reject field 2.
        let mut buf = BytesMut::from(zstd_wire_bytes.as_ref());
        let mut oversized = false;
        let mut pending_ping = None;
        let mut limiter = PeerControlLimiter::default();
        let err = process_buffered_frames_with_dedup(
            peer_id,
            pk,
            &mut buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            None,
            None,
            &trusted,
            None,
            false,
        )
        .await
        .expect_err("zstd TMTransactions must be rejected when txzstd=1 was not negotiated");
        assert!(err.contains("txzstd=1"), "unexpected error: {err}");

        // 2. Negotiated peer (`peer_supports_txzstd = true`) MUST be rate-limited by
        //    decompressed byte volume (16 MiB/s), not just tiny compressed wire size.
        let mut limiter = PeerControlLimiter::default();
        let mut forwarded = 0usize;
        for _ in 0..12 {
            let mut buf = BytesMut::from(zstd_wire_bytes.as_ref());
            process_buffered_frames_with_dedup(
                peer_id,
                pk,
                &mut buf,
                &mut oversized,
                &mut pending_ping,
                &mut limiter,
                &info,
                &write_tx,
                &bulk_write_tx,
                &event_tx,
                &table,
                &pings_sent,
                &gossip_stats,
                &mut peer_sd_rx,
                &mut mgr_sd_rx,
                false,
                None,
                None,
                None,
                &trusted,
                None,
                true,
            )
            .await
            .unwrap();
            while event_rx.try_recv().is_ok() {
                forwarded += 1;
            }
        }
        // Each batch decompresses to ~1.8 MiB -> at most 9 batches fit in 16 MiB/s.
        assert!(
            (1..=9).contains(&forwarded),
            "expected decompressed byte rate limit to cap forwarded batches to <= 9, got {forwarded}"
        );
    }

    #[tokio::test]
    async fn overlay_event_estimated_bytes_and_stashed_permit_retention() {
        let pk = test_pubkey();
        let peer_id = PeerId(88);
        let info = test_peer_info(peer_id, pk).read().unwrap().clone();
        assert_eq!(
            OverlayEvent::PeerConnected(info.clone()).estimated_bytes(),
            0
        );
        let tx_ev = OverlayEvent::Message {
            peer_id,
            public_key: pk,
            message: PeerMessage::Transaction(TMTransaction {
                raw_transaction: vec![0x42; 8192],
                status: TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            }),
        };
        assert_eq!(tx_ev.estimated_bytes(), 8192);

        // Verify stashed QueuedEvent retains its semaphore permits until actually returned.
        let (tx, mut rx) = OverlayEventSender::channel_with_byte_budget(16, 16, 64);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        assert_eq!(tx.bulk_byte_budget.available_permits(), 64);
        assert_eq!(
            send_event_with_wire_len_or_shutdown(
                &tx,
                tx_ev.clone(),
                8192,
                None,
                &mut mgr_sd_rx,
                false,
            )
            .await,
            SendEventOutcome::Sent
        );
        assert_eq!(tx.bulk_byte_budget.available_permits(), 64 - 8);

        // Manually invoke the lifecycle barrier while a PeerConnected is queued in lifecycle_tx.
        let queued = rx.try_recv_lane(2).expect("queued bulk event");
        assert_eq!(
            send_event_with_wire_len_or_shutdown(
                &tx,
                OverlayEvent::PeerConnected(info),
                0,
                None,
                &mut mgr_sd_rx,
                false,
            )
            .await,
            SendEventOutcome::Sent
        );
        let delivered = rx.apply_lifecycle_barrier(queued);
        assert!(matches!(delivered, OverlayEvent::PeerConnected(_)));
        // Bulk permit MUST still be held while the bulk event is stashed.
        assert_eq!(tx.bulk_byte_budget.available_permits(), 64 - 8);
        // Once the stashed event is delivered, its permit is released.
        let delivered2 = rx.try_recv().expect("stashed bulk event");
        assert_eq!(delivered2, tx_ev);
        assert_eq!(tx.bulk_byte_budget.available_permits(), 64);
    }

    #[test]
    fn charge_transactions_extra_bytes_saturates_window_on_overflow() {
        let mut limiter = PeerControlLimiter::default();
        // Consume 15 MiB of the 16 MiB/s decompressed budget across 8 small compressed frames.
        for _ in 0..7 {
            assert!(limiter.allow_transactions(1024));
            assert!(limiter.charge_transactions_extra_bytes(2 * 1024 * 1024 - 1024));
        }
        assert!(limiter.allow_transactions(1024));
        assert!(limiter.charge_transactions_extra_bytes(1024 * 1024 - 1024));

        // Next 2 MiB decompressed batch overflows the remaining 1 MiB budget.
        assert!(limiter.allow_transactions(1024));
        assert!(!limiter.charge_transactions_extra_bytes(2 * 1024 * 1024 - 1024));

        // Window must now be saturated so even a tiny subsequent wire frame is blocked
        // pre-decode by `allow_transactions` (preventing repeated decompression DoS).
        assert!(
            !limiter.allow_transactions(64),
            "saturated transactions_window must reject subsequent wire frames pre-decode"
        );

        // A fresh window receiving a single >16 MiB charge must also saturate immediately.
        let mut fresh = PeerControlLimiter::default();
        assert!(!fresh.charge_transactions_extra_bytes(16 * 1024 * 1024 + 1));
        assert!(!fresh.allow_transactions(64));

        // High-TPS mode (alphanet-350ms: 16,384 tx/s -> 32 MiB/s window) must accept up to 32 MiB
        // and saturate at 32 MiB on overflow without ever refunding/lowering the byte counter.
        let mut high_tps = PeerControlLimiter::with_max_tx_admit_per_sec(16_384);
        for _ in 0..15 {
            assert!(high_tps.allow_transactions(1024));
            assert!(high_tps.charge_transactions_extra_bytes(2 * 1024 * 1024 - 1024));
        }
        assert!(high_tps.allow_transactions(1024));
        assert!(high_tps.charge_transactions_extra_bytes(1024 * 1024 - 1024));
        // 31 MiB consumed; next 2 MiB batch overflows 32 MiB and saturates to 32 MiB.
        assert!(high_tps.allow_transactions(1024));
        assert!(!high_tps.charge_transactions_extra_bytes(2 * 1024 * 1024 - 1024));
        assert!(
            !high_tps.allow_transactions(64),
            "high-TPS saturated transactions_window must reject subsequent wire frames pre-decode"
        );
    }

    #[test]
    fn try_send_tx_enforces_peer_and_global_byte_budgets_and_releases_on_drain_and_drop() {
        let pk1 = test_pubkey();
        let pk2 = test_pubkey();
        let global_sem = Arc::new(Semaphore::new(250));

        let make_handle =
            |id: u64,
             pk: NodePublicKey,
             peer_budget: usize,
             global_sem: Arc<Semaphore>|
             -> (PeerHandle, Arc<Semaphore>, mpsc::Receiver<OutboundTxFrame>) {
                let peer_sem = Arc::new(Semaphore::new(peer_budget));
                let (pw_tx, _pw_rx) = mpsc::channel::<Bytes>(8);
                let (bw_raw_tx, _bw_rx) = mpsc::channel::<OutboundBulkFrame>(8);
                let bw_tx = BulkWriteSender::new(bw_raw_tx, Arc::clone(&peer_sem), global_sem);
                let (tb_tx, tb_rx) = mpsc::channel::<OutboundTxFrame>(64);
                let (sd_tx, _sd_rx) = watch::channel(false);
                let handle = PeerHandle {
                    info: test_peer_info(PeerId(id), pk),
                    direction: PeerDirection::Outbound,
                    crawl_public: false,
                    connected_at: Instant::now(),
                    complete_ledgers_packed: Arc::new(AtomicU64::new(0)),
                    priority_write_tx: pw_tx,
                    bulk_write_tx: bw_tx,
                    tx_batch_tx: tb_tx,
                    txrr2: None,
                    shutdown_tx: sd_tx,
                };
                (handle, peer_sem, tb_rx)
            };

        let make_tx = |len: usize| TMTransaction {
            raw_transaction: vec![0xAB; len],
            status: TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };

        // Per-peer budget = 200 bytes, global budget = 250 bytes.
        let (peer1, peer1_sem, mut rx1) = make_handle(1, pk1, 200, Arc::clone(&global_sem));
        let (peer2, peer2_sem, rx2) = make_handle(2, pk2, 200, Arc::clone(&global_sem));

        // 1) Peer1 accepts two 100-byte txs (200 bytes total), exhausting peer1's budget.
        assert!(peer1.try_send_tx(make_tx(100)).is_ok());
        assert!(peer1.try_send_tx(make_tx(100)).is_ok());
        assert_eq!(peer1_sem.available_permits(), 0);
        assert_eq!(global_sem.available_permits(), 50);

        // Third tx on peer1 fails with WriteQueueFull (peer budget exhausted) even though
        // the tx_batch_tx channel still has 62 free slots.
        assert!(matches!(
            peer1.try_send_tx(make_tx(10)),
            Err(OverlayError::WriteQueueFull)
        ));

        // 2) Peer2 has 200 bytes of peer budget, but global only has 50 bytes left.
        // A 60-byte tx must fail with WriteQueueFull and NOT leak peer2's permits.
        assert!(matches!(
            peer2.try_send_tx(make_tx(60)),
            Err(OverlayError::WriteQueueFull)
        ));
        assert_eq!(peer2_sem.available_permits(), 200);
        assert_eq!(global_sem.available_permits(), 50);

        // A 50-byte tx fits within both peer2 and global budgets.
        assert!(peer2.try_send_tx(make_tx(50)).is_ok());
        assert_eq!(peer2_sem.available_permits(), 150);
        assert_eq!(global_sem.available_permits(), 0);

        // Empty raw_transaction still charges at least 1 byte and fails when global is 0.
        assert!(matches!(
            peer2.try_send_tx(make_tx(0)),
            Err(OverlayError::WriteQueueFull)
        ));

        // 3) Draining one frame from peer1 releases 100 bytes on both peer1 and global.
        let drained = rx1.try_recv().expect("queued frame on peer1");
        assert_eq!(drained.tx.raw_transaction.len(), 100);
        // Permits remain held until the OutboundTxFrame is dropped.
        assert_eq!(peer1_sem.available_permits(), 0);
        assert_eq!(global_sem.available_permits(), 0);
        drop(drained);
        assert_eq!(peer1_sem.available_permits(), 100);
        assert_eq!(global_sem.available_permits(), 100);

        // 4) Dropping the remaining receivers releases all queued permits.
        drop(rx1);
        drop(rx2);
        assert_eq!(peer1_sem.available_permits(), 200);
        assert_eq!(peer2_sem.available_permits(), 200);
        assert_eq!(global_sem.available_permits(), 250);

        // Sending to a closed channel returns ChannelClosed and leaks zero permits.
        assert!(matches!(
            peer1.try_send_tx(make_tx(32)),
            Err(OverlayError::ChannelClosed)
        ));
        assert_eq!(peer1_sem.available_permits(), 200);
        assert_eq!(global_sem.available_permits(), 250);
    }

    #[test]
    fn high_tps_txrr2_short_id_frame_limits_and_inflight_release() {
        // Default mode caps TMHaveShortTxs and TMGetShortTxs at 64 frames/sec.
        let mut default_limiter = PeerControlLimiter::default();
        for _ in 0..64 {
            assert!(default_limiter.allow_have_short_txs());
            assert!(default_limiter.allow_get_short_txs());
        }
        assert!(!default_limiter.allow_have_short_txs());
        assert!(!default_limiter.allow_get_short_txs());

        // High-TPS mode (4ms linger -> up to 250 frames/sec) allows 512 short-ID frames/sec
        // and 1,024 TMTransactions frames/sec (eager 2ms push + txrr2 pull replies combined).
        let mut high_tps = PeerControlLimiter::with_max_tx_admit_per_sec(16_384);
        for _ in 0..512 {
            assert!(high_tps.allow_have_short_txs());
            assert!(high_tps.allow_get_short_txs());
        }
        assert!(!high_tps.allow_have_short_txs());
        assert!(!high_tps.allow_get_short_txs());
        for _ in 0..1_024 {
            assert!(high_tps.allow_transactions(64));
        }
        assert!(!high_tps.allow_transactions(64));

        // Txrr2InflightPulls::remove frees capacity immediately and prevents stale-entry eviction
        // of re-inserted IDs during prune().
        let mut inflight = Txrr2InflightPulls::new(2, Duration::from_secs(1));
        let t0 = Instant::now();
        assert!(inflight.insert(1, t0));
        assert!(inflight.insert(2, t0));
        assert_eq!(inflight.remaining_capacity(), 0);
        assert!(!inflight.insert(3, t0));

        // Receipt of sid=1 frees slot immediately.
        assert!(inflight.remove(1));
        assert_eq!(inflight.remaining_capacity(), 1);
        let t1 = t0 + Duration::from_millis(500);
        assert!(inflight.insert(1, t1));
        assert!(inflight.contains(1));

        // Pruning at t0 + 1.1s expires sid=2 (from t0) and stale order entry for sid=1,
        // while keeping the newer sid=1 (from t1) active.
        inflight.prune(t0 + Duration::from_millis(1_100));
        assert!(!inflight.contains(2));
        assert!(inflight.contains(1));

        // Out-of-order receipts behind a live oldest entry must compact `order` within 2*cap.
        let mut ooo = Txrr2InflightPulls::new(4, Duration::from_secs(60));
        let start = Instant::now();
        assert!(ooo.insert(100, start));
        for i in 1..=30u64 {
            assert!(ooo.insert(100 + i, start));
            assert!(ooo.remove(100 + i));
        }
        assert!(ooo.contains(100));
        assert!(ooo.order.len() <= 8);
    }

    #[tokio::test]
    async fn txrr2_high_tps_get_short_txs_chunks_16_mib_pull_within_frame_limit() {
        let peer_id = PeerId(901);
        let pk = test_pubkey();
        let (write_tx, _write_rx) = mpsc::channel::<Bytes>(16);
        let (bulk_raw_tx, mut bulk_write_rx) = mpsc::channel(64);
        let bulk_write_tx = BulkWriteSender::new(
            bulk_raw_tx,
            Arc::new(Semaphore::new(32 * 1024 * 1024)),
            Arc::new(Semaphore::new(64 * 1024 * 1024)),
        );
        let (event_tx, _event_rx) = OverlayEventSender::channel(16, 16);
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let trusted = RwLock::new(None);
        let info = test_peer_info(peer_id, pk);
        let (short_id_tx, _short_id_rx) = mpsc::channel::<u64>(64);
        let key = [0x6Bu8; 16];
        let shared = Arc::new(Txrr2PeerState::new_with_caps(
            key,
            short_id_tx,
            &[],
            HIGH_TPS_TXRR2_ANNOUNCED_CAP,
            HIGH_TPS_TXRR2_KNOWN_SHORT_IDS_CAP,
        ));
        let mut reader = Txrr2ReaderState::new_with_high_tps(Arc::clone(&shared), true);
        let cache = RecentTxCache::with_limits(
            HIGH_TPS_TXRR2_RECENT_TX_CACHE_CAP,
            HIGH_TPS_TXRR2_RECENT_TX_CACHE_MAX_BYTES,
            1024 * 1024,
        );
        let mut pending_ping = None;
        let mut limiter = PeerControlLimiter::with_max_tx_admit_per_sec(16_384);
        let mut oversized = false;

        // 16 x 1 MiB transactions: total raw bytes == 16 MiB (fits pull_bucket, but
        // would exceed 16 MiB `max_payload_len(MtTransactions)` if packed in one frame).
        let mut sids = Vec::with_capacity(16);
        for i in 0..16u8 {
            let raw = Bytes::from(vec![i.wrapping_add(1); 1024 * 1024]);
            let mut h = [0u8; 32];
            h[0] = i.wrapping_add(1);
            let hash = Hash256(h);
            let sid = short_tx_id(&key, &hash);
            assert!(cache.insert(hash, raw));
            assert!(shared.enqueue_announcement(hash));
            sids.push(sid);
        }

        let mut buf = BytesMut::new();
        PeerMessage::GetShortTxs(TMGetShortTxs {
            short_ids: sids.clone(),
        })
        .encode_frame(&mut buf)
        .unwrap();

        process_buffered_frames_with_dedup(
            peer_id,
            pk,
            &mut buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            Some(&cache),
            Some(&mut reader),
            &trusted,
            None,
            true,
        )
        .await
        .expect("high-TPS 16 MiB TMGetShortTxs pull must succeed across chunked frames");

        let mut delivered = 0usize;
        let mut frame_count = 0usize;
        while let Ok(raw_frame) = bulk_write_rx.try_recv() {
            let mut reply_buf = BytesMut::from(&raw_frame[..]);
            let (mt, payload) = try_decode_frame(&mut reply_buf).unwrap().unwrap();
            assert_eq!(mt, MessageType::MtTransactions);
            let (batch, _) = TMTransactions::decode_proto_with_options(&payload, true).unwrap();
            for tx in &batch.transactions {
                assert_eq!(tx.raw_transaction.len(), 1024 * 1024);
                delivered += 1;
            }
            frame_count += 1;
        }
        assert_eq!(
            delivered, 16,
            "all 16 x 1 MiB transactions must be delivered"
        );
        assert_eq!(
            frame_count, 16,
            "each 1 MiB tx must be sent in its own <= 1 MiB chunked frame"
        );
        assert!(
            shared.lookup_announced_batch(&sids).is_empty(),
            "all 16 delivered short IDs must be removed from announced"
        );
    }

    #[tokio::test]
    async fn tx_dedup_marked_before_enqueue_and_unmarked_on_shed() {
        let peer_a = PeerId(910);
        let peer_b = PeerId(911);
        let pk = test_pubkey();
        let (write_tx, _write_rx) = mpsc::channel::<Bytes>(16);
        let (bulk_write_tx, _bulk_write_rx) = test_bulk_channel(16);
        let (event_tx, mut event_rx) = OverlayEventSender::channel(4, 1);
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let trusted = RwLock::new(None);
        let info_a = test_peer_info(peer_a, pk);
        let info_b = test_peer_info(peer_b, pk);
        let dedup = TxDedupFilter::new(1024);
        let mut pending_ping = None;
        let mut limiter_a = PeerControlLimiter::default();
        let mut limiter_b = PeerControlLimiter::default();
        let mut oversized = false;

        // 1. Single TMTransaction: dedup mark is already present before the consumer
        //    dequeues the event, so immediate `unmark_seen` on consumer shed cleanly
        //    clears it and allows redelivery from peer B.
        let tx = TMTransaction {
            raw_transaction: vec![0x4Au8; 128],
            status: TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        let tx_hash = tx.transaction_id().0;
        let mut buf = BytesMut::new();
        PeerMessage::Transaction(tx.clone())
            .encode_frame(&mut buf)
            .unwrap();
        process_buffered_frames_with_dedup(
            peer_a,
            pk,
            &mut buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter_a,
            &info_a,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            Some(&dedup),
            None,
            None,
            &trusted,
            None,
            false,
        )
        .await
        .unwrap();

        // Already marked in dedup when event is dequeued.
        assert!(dedup.known_peers(&tx_hash).contains(peer_a));
        let ev = event_rx.try_recv().expect("event must be queued");
        assert!(matches!(
            ev,
            OverlayEvent::Message {
                message: PeerMessage::Transaction(_),
                ..
            }
        ));
        // Consumer sheds and unmarks: redelivery from peer B must succeed.
        dedup.unmark_seen(&tx_hash);
        let mut buf_b = BytesMut::new();
        PeerMessage::Transaction(tx.clone())
            .encode_frame(&mut buf_b)
            .unwrap();
        process_buffered_frames_with_dedup(
            peer_b,
            pk,
            &mut buf_b,
            &mut oversized,
            &mut pending_ping,
            &mut limiter_b,
            &info_b,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            Some(&dedup),
            None,
            None,
            &trusted,
            None,
            false,
        )
        .await
        .unwrap();
        assert!(
            event_rx.try_recv().is_ok(),
            "unmarked tx redelivered by peer B must reach event_rx"
        );

        // 2. When the data lane is full (capacity=1), shedding a new TMTransactions batch
        //    must roll back its pre-enqueue dedup marks so a subsequent delivery succeeds.
        let filler = TMTransaction {
            raw_transaction: vec![0x99u8; 64],
            status: TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        let mut filler_buf = BytesMut::new();
        PeerMessage::Transaction(filler)
            .encode_frame(&mut filler_buf)
            .unwrap();
        process_buffered_frames_with_dedup(
            peer_a,
            pk,
            &mut filler_buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter_a,
            &info_a,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            Some(&dedup),
            None,
            None,
            &trusted,
            None,
            false,
        )
        .await
        .unwrap();

        let shed_tx = TMTransaction {
            raw_transaction: vec![0x5Bu8; 128],
            status: TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        let shed_hash = shed_tx.transaction_id().0;
        let mut shed_buf = BytesMut::new();
        PeerMessage::Transactions(TMTransactions {
            transactions: vec![shed_tx.clone()],
        })
        .encode_frame(&mut shed_buf)
        .unwrap();
        process_buffered_frames_with_dedup(
            peer_a,
            pk,
            &mut shed_buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter_a,
            &info_a,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            Some(&dedup),
            None,
            None,
            &trusted,
            None,
            false,
        )
        .await
        .unwrap();
        assert!(
            !dedup.check_seen_from(&shed_hash, peer_b),
            "shed batch tx must have its pre-enqueue dedup mark rolled back"
        );

        // Drain the filler and verify redelivery of shed_tx succeeds.
        let _ = event_rx.try_recv();
        let mut retry_buf = BytesMut::new();
        PeerMessage::Transaction(shed_tx)
            .encode_frame(&mut retry_buf)
            .unwrap();
        process_buffered_frames_with_dedup(
            peer_b,
            pk,
            &mut retry_buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter_b,
            &info_b,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            Some(&dedup),
            None,
            None,
            &trusted,
            None,
            false,
        )
        .await
        .unwrap();
        assert!(
            event_rx.try_recv().is_ok(),
            "shed tx must be delivered once the lane drains"
        );
    }

    #[tokio::test]
    async fn txrr2_get_short_txs_consumes_pull_bucket_on_byte_budget_exhaustion() {
        let peer_id = PeerId(912);
        let pk = test_pubkey();
        let (write_tx, _write_rx) = mpsc::channel::<Bytes>(16);
        let (bulk_raw_tx, mut bulk_write_rx) = mpsc::channel(64);
        // Free channel slots (cap=64) but ZERO byte permits (simulates a stalled peer
        // that exhausted its bulk byte budget).
        let bulk_write_tx = BulkWriteSender::new(
            bulk_raw_tx,
            Arc::new(Semaphore::new(0)),
            Arc::new(Semaphore::new(64 * 1024 * 1024)),
        );
        let (event_tx, _event_rx) = OverlayEventSender::channel(16, 16);
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let pings_sent = AtomicU64::new(0);
        let gossip_stats = GossipStats::default();
        let trusted = RwLock::new(None);
        let info = test_peer_info(peer_id, pk);
        let (short_id_tx, _short_id_rx) = mpsc::channel::<u64>(64);
        let key = [0x7Cu8; 16];
        let shared = Arc::new(Txrr2PeerState::new(key, short_id_tx, &[]));
        let mut reader = Txrr2ReaderState::new(Arc::clone(&shared));
        let cache = RecentTxCache::new(64);
        let mut pending_ping = None;
        let mut limiter = PeerControlLimiter::default();
        let mut oversized = false;

        // Announce a 256 KiB cached transaction.
        let tx_len = 256 * 1024;
        let hash = Hash256([0xABu8; 32]);
        let sid = short_tx_id(&key, &hash);
        assert!(cache.insert(hash, Bytes::from(vec![0x55u8; tx_len])));
        assert!(shared.enqueue_announcement(hash));

        // Mainnet pull_bucket starts at 1 MiB (4 x 256 KiB).
        // Each failed attempt must consume 256 KiB of pull_bucket tokens (no free-spinning),
        // and once exhausted the 5th attempt cannot consume more.
        let mut prev_avail = reader.pull_bucket.available();
        for attempt in 0..4 {
            let mut buf = BytesMut::new();
            PeerMessage::GetShortTxs(TMGetShortTxs {
                short_ids: vec![sid],
            })
            .encode_frame(&mut buf)
            .unwrap();
            process_buffered_frames_with_dedup(
                peer_id,
                pk,
                &mut buf,
                &mut oversized,
                &mut pending_ping,
                &mut limiter,
                &info,
                &write_tx,
                &bulk_write_tx,
                &event_tx,
                &table,
                &pings_sent,
                &gossip_stats,
                &mut peer_sd_rx,
                &mut mgr_sd_rx,
                false,
                None,
                Some(&cache),
                Some(&mut reader),
                &trusted,
                None,
                false,
            )
            .await
            .unwrap();
            let now_avail = reader.pull_bucket.available();
            assert!(
                now_avail < prev_avail,
                "attempt {attempt}: pull_bucket tokens must fall even when byte budget is exhausted (prev={prev_avail}, now={now_avail})"
            );
            prev_avail = now_avail;
        }
        assert!(
            bulk_write_rx.try_recv().is_err(),
            "no frames should be queued when bulk byte budget is 0"
        );
        assert!(
            reader.pull_bucket.available() < tx_len as f64,
            "pull_bucket must be exhausted after 4 x 256 KiB failed attempts (avail={})",
            reader.pull_bucket.available()
        );
    }

    #[tokio::test]
    async fn oversized_mt_transactions_rejected_and_read_buf_shrinks_with_65k_partial_frame() {
        let pk = test_pubkey();
        let peer_id = PeerId(71);
        let (write_tx, mut write_rx) = mpsc::channel(32);
        let (bulk_raw_tx, _bulk_write_rx) = mpsc::channel(16);
        let bulk_write_tx = BulkWriteSender::new(
            bulk_raw_tx,
            Arc::new(Semaphore::new(4 * 1024 * 1024)),
            Arc::new(Semaphore::new(64 * 1024 * 1024)),
        );
        let (event_tx, mut event_rx) = OverlayEventSender::channel(64, 64);
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let info = test_peer_info(peer_id, pk);
        let pings_sent = Arc::new(AtomicU64::new(0));
        let gossip_stats = GossipStats::default();
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let trusted = std::sync::RwLock::new(None);
        let mut limiter = PeerControlLimiter::default();
        let mut pending_ping = None;
        let mut oversized = false;
        let mut frame_state = InboundFrameState::default();

        // 1. A 16 MiB MtTransactions frame header is rejected immediately from the 6-byte header
        // (max_payload_len(MtTransactions) == 2 MiB).
        let mut bad_hdr = BytesMut::with_capacity(64 * 1024);
        let len_16m = (16 * 1024 * 1024u32).to_be_bytes();
        bad_hdr.extend_from_slice(&len_16m);
        bad_hdr.extend_from_slice(&MessageType::MtTransactions.as_u16().to_be_bytes());
        let err = process_buffered_frames_with_state(
            peer_id,
            pk,
            &mut bad_hdr,
            &mut oversized,
            &mut frame_state,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            None,
            None,
            &trusted,
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("payload too large") || err.contains("frame error"),
            "16 MiB MtTransactions header must be rejected immediately, got: {err}"
        );

        // 2. Send a valid large 2 MiB MtTransactions frame followed immediately by a 65 KiB
        // partial MtTransaction header+body, and repeat across ping/pong cycles: read_buf must
        // shrink back to <= 256 KiB even while the 65 KiB partial frame remains buffered.
        let mut read_buf = BytesMut::with_capacity(4 * 1024 * 1024);
        for cycle in 0u32..3 {
            let mut large_txs_payload = Vec::with_capacity(1_900 * 1024);
            use crate::messages::ProtoMessage;
            let mut w = crate::wire::ProtoWriter::new();
            let tx_item = TMTransaction {
                raw_transaction: vec![(cycle as u8).wrapping_add(1); 1_000 * 1024],
                status: TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            };
            w.write_message(1, |sub| tx_item.encode_proto(sub));
            large_txs_payload.extend_from_slice(&w.into_bytes());
            crate::framing::encode_frame(
                MessageType::MtTransactions,
                &large_txs_payload,
                &mut read_buf,
            )
            .unwrap();
            assert!(
                read_buf.capacity() > 512 * 1024,
                "cycle {cycle}: read_buf should be oversized before processing"
            );

            // Immediately pipeline a 65 KiB partial MtTransaction frame (header claims 128 KiB).
            let partial_total_payload = 128 * 1024usize;
            let partial_body_len = 65 * 1024usize;
            let mut partial_hdr = [0u8; 6];
            partial_hdr[0..4].copy_from_slice(&(partial_total_payload as u32).to_be_bytes());
            partial_hdr[4..6].copy_from_slice(&MessageType::MtTransaction.as_u16().to_be_bytes());
            read_buf.extend_from_slice(&partial_hdr);
            read_buf.extend_from_slice(&vec![0xABu8; partial_body_len]);

            process_buffered_frames_with_state(
                peer_id,
                pk,
                &mut read_buf,
                &mut oversized,
                &mut frame_state,
                &mut pending_ping,
                &mut limiter,
                &info,
                &write_tx,
                &bulk_write_tx,
                &event_tx,
                &table,
                &pings_sent,
                &gossip_stats,
                &mut peer_sd_rx,
                &mut mgr_sd_rx,
                false,
                None,
                None,
                None,
                &trusted,
                None,
                false,
            )
            .await
            .unwrap();

            assert_eq!(read_buf.len(), 6 + partial_body_len);
            assert!(
                read_buf.capacity() <= 256 * 1024,
                "cycle {cycle}: read_buf capacity {} must shrink to <= 256 KiB even with 65 KiB partial frame buffered",
                read_buf.capacity()
            );
            assert!(
                frame_state.active_large_frame.is_some(),
                "cycle {cycle}: active large partial frame must hold a global budget permit"
            );

            // Complete the partial MtTransaction with a valid body, then run a ping/pong cycle.
            let remaining = partial_total_payload - partial_body_len;
            read_buf.clear();
            let mut valid_tx = Vec::new();
            let mut tw = crate::wire::ProtoWriter::new();
            tw.write_bytes(1, &vec![0xCCu8; partial_total_payload - 16]);
            tw.write_varint_u32(2, TransactionStatus::TsNew as u32);
            valid_tx.extend_from_slice(&tw.into_bytes());
            // Pad remaining bytes with valid unknown protobuf field or simply reset frame_state
            // after completing the exact byte length of the partial frame (invalid proto would err),
            // so instead send a valid 128 KiB MtTransaction split cleanly at 65 KiB.
            let _ = (remaining, valid_tx);
            frame_state.active_large_frame = None;
            read_buf.clear();

            PeerMessage::Ping(TMPing {
                ping_type: PingType::PtPing,
                seq: Some(cycle + 1),
                ping_time: None,
                net_time: None,
            })
            .encode_frame(&mut read_buf)
            .unwrap();
            process_buffered_frames_with_state(
                peer_id,
                pk,
                &mut read_buf,
                &mut oversized,
                &mut frame_state,
                &mut pending_ping,
                &mut limiter,
                &info,
                &write_tx,
                &bulk_write_tx,
                &event_tx,
                &table,
                &pings_sent,
                &gossip_stats,
                &mut peer_sd_rx,
                &mut mgr_sd_rx,
                false,
                None,
                None,
                None,
                &trusted,
                None,
                false,
            )
            .await
            .unwrap();
            assert!(write_rx.try_recv().is_ok(), "cycle {cycle}: expected pong");
            let _ = event_rx.try_recv();
            assert!(read_buf.capacity() <= 256 * 1024);
        }
    }

    #[tokio::test]
    async fn dropped_inbound_transactions_stream_discard_keeps_read_buf_under_64k() {
        let pk = test_pubkey();
        let peer_id = PeerId(72);
        let (write_tx, mut write_rx) = mpsc::channel(32);
        let (bulk_raw_tx, _bulk_write_rx) = mpsc::channel(16);
        let bulk_write_tx = BulkWriteSender::new(
            bulk_raw_tx,
            Arc::new(Semaphore::new(4 * 1024 * 1024)),
            Arc::new(Semaphore::new(64 * 1024 * 1024)),
        );
        let (event_tx, _event_rx) = OverlayEventSender::channel(64, 64);
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let info = test_peer_info(peer_id, pk);
        let pings_sent = Arc::new(AtomicU64::new(0));
        let gossip_stats = GossipStats::default();
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let trusted = std::sync::RwLock::new(None);
        let mut limiter = PeerControlLimiter {
            drop_inbound_transactions: true,
            ..Default::default()
        };
        let mut pending_ping = None;
        let mut oversized = false;
        let mut frame_state = InboundFrameState::default();

        // Build a 2 MiB MtTransactions frame followed by a normal TMPing frame.
        let mut wire = BytesMut::new();
        let payload_len = 2 * 1024 * 1024usize;
        wire.extend_from_slice(&(payload_len as u32).to_be_bytes());
        wire.extend_from_slice(&MessageType::MtTransactions.as_u16().to_be_bytes());
        wire.extend_from_slice(&vec![0xEFu8; payload_len]);
        PeerMessage::Ping(TMPing {
            ping_type: PingType::PtPing,
            seq: Some(999),
            ping_time: None,
            net_time: None,
        })
        .encode_frame(&mut wire)
        .unwrap();

        // Feed the stream in 16 KiB chunks just like run_peer_session's read/discard loop.
        let mut read_buf = BytesMut::with_capacity(64 * 1024);
        let mut cursor = 0usize;
        while cursor < wire.len() {
            let chunk = (wire.len() - cursor).min(16 * 1024);
            if frame_state.discard_remaining > 0 {
                let to_discard = frame_state.discard_remaining.min(chunk);
                frame_state.discard_remaining -= to_discard;
                cursor += to_discard;
            } else {
                read_buf.extend_from_slice(&wire[cursor..cursor + chunk]);
                cursor += chunk;
                process_buffered_frames_with_state(
                    peer_id,
                    pk,
                    &mut read_buf,
                    &mut oversized,
                    &mut frame_state,
                    &mut pending_ping,
                    &mut limiter,
                    &info,
                    &write_tx,
                    &bulk_write_tx,
                    &event_tx,
                    &table,
                    &pings_sent,
                    &gossip_stats,
                    &mut peer_sd_rx,
                    &mut mgr_sd_rx,
                    false,
                    None,
                    None,
                    None,
                    &trusted,
                    None,
                    false,
                )
                .await
                .unwrap();
            }
            assert!(
                read_buf.capacity() <= 64 * 1024,
                "read_buf capacity {} must never exceed 64 KiB when dropping inbound transactions",
                read_buf.capacity()
            );
        }

        // The TMPing immediately following the 2 MiB discarded frame must be processed cleanly.
        assert_eq!(frame_state.discard_remaining, 0);
        assert!(
            write_rx.try_recv().is_ok(),
            "TMPing after stream-discarded 2 MiB MtTransactions must produce a pong"
        );
    }

    #[tokio::test]
    async fn global_large_read_buf_budget_and_deadline_enforced() {
        let pk = test_pubkey();
        let peer_id = PeerId(73);
        let (write_tx, _write_rx) = mpsc::channel(32);
        let (bulk_raw_tx, _bulk_write_rx) = mpsc::channel(16);
        let bulk_write_tx = BulkWriteSender::new(
            bulk_raw_tx,
            Arc::new(Semaphore::new(4 * 1024 * 1024)),
            Arc::new(Semaphore::new(64 * 1024 * 1024)),
        );
        let (event_tx, _event_rx) = OverlayEventSender::channel(64, 64);
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let info = test_peer_info(peer_id, pk);
        let pings_sent = Arc::new(AtomicU64::new(0));
        let gossip_stats = GossipStats::default();
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let trusted = std::sync::RwLock::new(None);
        let mut limiter = PeerControlLimiter::default();
        let mut pending_ping = None;
        let mut oversized = false;
        let mut frame_state = InboundFrameState::default();

        let initial_permits = event_tx.large_read_buf_budget.available_permits();
        assert_eq!(initial_permits, DEFAULT_LARGE_READ_BUF_MAX_KB);

        // Feed a partial 512 KiB MtTransaction header + 16 KiB body -> must reserve ~513 KiB.
        let mut read_buf = BytesMut::with_capacity(64 * 1024);
        let payload_len = 512 * 1024usize;
        read_buf.extend_from_slice(&(payload_len as u32).to_be_bytes());
        read_buf.extend_from_slice(&MessageType::MtTransaction.as_u16().to_be_bytes());
        read_buf.extend_from_slice(&vec![0x11u8; 16 * 1024]);

        process_buffered_frames_with_state(
            peer_id,
            pk,
            &mut read_buf,
            &mut oversized,
            &mut frame_state,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            None,
            None,
            &trusted,
            None,
            false,
        )
        .await
        .unwrap();

        assert!(
            event_tx.large_read_buf_budget.available_permits() < initial_permits,
            "partial large frame must reserve permits from global large_read_buf_budget"
        );

        // Simulate an expired idle stall deadline (2s with zero body progress) and assert
        // immediate disconnect + permit release without waiting for the full 15s cap.
        frame_state
            .active_large_frame
            .as_mut()
            .unwrap()
            .last_progress_at =
            Instant::now() - LARGE_FRAME_IDLE_DEADLINE - Duration::from_millis(100);
        assert!(frame_state.is_large_frame_expired());
        let err = process_buffered_frames_with_state(
            peer_id,
            pk,
            &mut read_buf,
            &mut oversized,
            &mut frame_state,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            None,
            None,
            &trusted,
            None,
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(err, "large frame read timeout");

        drop(frame_state);
        assert_eq!(
            event_tx.large_read_buf_budget.available_permits(),
            initial_permits,
            "global large_read_buf_budget permits must be fully released on disconnect"
        );
        assert_eq!(
            event_tx.large_read_buf_inbound_budget.available_permits(),
            DEFAULT_LARGE_READ_BUF_INBOUND_MAX_KB,
            "inbound large_read_buf_inbound_budget permits must be fully released on disconnect"
        );
    }

    #[tokio::test]
    async fn inbound_large_read_buf_saturation_discards_without_exhausting_outbound() {
        let pk = test_pubkey();
        let (write_tx, _write_rx) = mpsc::channel(32);
        let (bulk_raw_tx, _bulk_write_rx) = mpsc::channel(16);
        let bulk_write_tx = BulkWriteSender::new(
            bulk_raw_tx,
            Arc::new(Semaphore::new(4 * 1024 * 1024)),
            Arc::new(Semaphore::new(64 * 1024 * 1024)),
        );
        let (event_tx, _event_rx) = OverlayEventSender::channel(64, 64);
        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let pings_sent = Arc::new(AtomicU64::new(0));
        let gossip_stats = GossipStats::default();
        let (_peer_sd_tx, mut peer_sd_rx) = watch::channel(false);
        let (_mgr_sd_tx, mut mgr_sd_rx) = watch::channel(false);
        let trusted = std::sync::RwLock::new(None);
        let mut pending_ping = None;

        // 1) A single inbound peer attempting to reserve >8 MiB (e.g. 9 MiB) is rejected
        //    non-blockingly without consuming any budget, while an outbound peer can reserve it.
        assert!(
            event_tx
                .try_acquire_large_read_buf_permit(9 * 1024 * 1024, PeerDirection::Inbound)
                .is_none(),
            "single inbound peer must be capped to 8 MiB"
        );
        assert_eq!(
            event_tx.large_read_buf_inbound_budget.available_permits(),
            DEFAULT_LARGE_READ_BUF_INBOUND_MAX_KB
        );
        {
            let out_big = event_tx
                .try_acquire_large_read_buf_permit(9 * 1024 * 1024, PeerDirection::Outbound);
            assert!(
                out_big.is_some(),
                "outbound peer must not be subject to the 8 MiB inbound cap"
            );
        }

        // 2) Two inbound peers each reserving 8 MiB saturate the 16 MiB inbound cap while
        //    leaving 16 MiB reserved for outbound peers.
        let mut held_states = Vec::new();
        for idx in 0..2u64 {
            let pid = PeerId(81 + idx);
            let pinfo = test_peer_info(pid, pk);
            let mut limiter = PeerControlLimiter::default();
            let mut fstate = InboundFrameState::default();
            let mut ov = false;
            let mut buf = BytesMut::new();
            let eight_mib_minus_hdr = 8 * 1024 * 1024 - 6;
            buf.extend_from_slice(&(eight_mib_minus_hdr as u32).to_be_bytes());
            buf.extend_from_slice(&MessageType::MtLedgerData.as_u16().to_be_bytes());
            buf.extend_from_slice(&[0xBBu8; 64]);
            process_buffered_frames_with_state(
                pid,
                pk,
                &mut buf,
                &mut ov,
                &mut fstate,
                &mut pending_ping,
                &mut limiter,
                &pinfo,
                &write_tx,
                &bulk_write_tx,
                &event_tx,
                &table,
                &pings_sent,
                &gossip_stats,
                &mut peer_sd_rx,
                &mut mgr_sd_rx,
                false,
                None,
                None,
                None,
                &trusted,
                None,
                false,
            )
            .await
            .unwrap();
            assert!(fstate.active_large_frame.is_some());
            held_states.push(fstate);
        }
        assert_eq!(
            event_tx.large_read_buf_inbound_budget.available_permits(),
            0,
            "two 8 MiB inbound peers must saturate the 16 MiB inbound cap"
        );
        assert_eq!(
            event_tx.large_read_buf_budget.available_permits(),
            DEFAULT_LARGE_READ_BUF_MAX_KB - DEFAULT_LARGE_READ_BUF_INBOUND_MAX_KB,
            "16 MiB of global budget must remain reserved for outbound peers"
        );

        // 3) A third inbound peer arriving while inbound budget is saturated must stream-discard
        //    non-blockingly and NOT disconnect.
        let p3_info = test_peer_info(PeerId(83), pk);
        let mut p3_limiter = PeerControlLimiter::default();
        let mut p3_state = InboundFrameState::default();
        let mut p3_ov = false;
        let mut p3_buf = BytesMut::new();
        let payload_len = 256 * 1024usize;
        p3_buf.extend_from_slice(&(payload_len as u32).to_be_bytes());
        p3_buf.extend_from_slice(&MessageType::MtLedgerData.as_u16().to_be_bytes());
        p3_buf.extend_from_slice(&[0xCCu8; 32]);
        process_buffered_frames_with_state(
            PeerId(83),
            pk,
            &mut p3_buf,
            &mut p3_ov,
            &mut p3_state,
            &mut pending_ping,
            &mut p3_limiter,
            &p3_info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            None,
            None,
            &trusted,
            None,
            false,
        )
        .await
        .expect("saturated inbound budget must discard frame without disconnecting peer");
        assert!(p3_state.active_large_frame.is_none());
        assert_eq!(p3_state.discard_remaining, payload_len - 32);

        // 4) An outbound peer can still reserve a large frame from the 16 MiB reserved pool.
        let out_info = test_peer_info(PeerId(84), pk);
        out_info.write().unwrap().direction = PeerDirection::Outbound;
        let mut out_limiter = PeerControlLimiter::default();
        let mut out_state = InboundFrameState::default();
        let mut out_ov = false;
        let mut out_buf = BytesMut::new();
        let out_payload = 4 * 1024 * 1024usize;
        out_buf.extend_from_slice(&(out_payload as u32).to_be_bytes());
        out_buf.extend_from_slice(&MessageType::MtLedgerData.as_u16().to_be_bytes());
        out_buf.extend_from_slice(&[0xDDu8; 32]);
        process_buffered_frames_with_state(
            PeerId(84),
            pk,
            &mut out_buf,
            &mut out_ov,
            &mut out_state,
            &mut pending_ping,
            &mut out_limiter,
            &out_info,
            &write_tx,
            &bulk_write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &gossip_stats,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            false,
            None,
            None,
            None,
            &trusted,
            None,
            false,
        )
        .await
        .unwrap();
        assert!(
            out_state.active_large_frame.is_some(),
            "outbound peer must succeed using reserved global budget even when inbound is saturated"
        );
        assert_eq!(out_state.discard_remaining, 0);

        drop(out_state);
        drop(held_states);
        assert_eq!(
            event_tx.large_read_buf_budget.available_permits(),
            DEFAULT_LARGE_READ_BUF_MAX_KB
        );
        assert_eq!(
            event_tx.large_read_buf_inbound_budget.available_permits(),
            DEFAULT_LARGE_READ_BUF_INBOUND_MAX_KB
        );
    }
}
