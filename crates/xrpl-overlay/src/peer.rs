//! Async Tokio peer state machine, ping/pong keepalive, and framed I/O session loop.

use core::fmt;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use xrpl_crypto::{Hash256, NodePublicKey, SecretKey};

use crate::error::OverlayError;
use crate::framing::try_decode_frame;
use crate::handshake::{PeerHandshakeInfo, ProtocolVersion};
use crate::messages::{NodeStatus, PeerMessage, PingType, TMPing};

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
    /// Peer lifecycle events (`PeerConnected`, `PeerDisconnected`) and consensus/topology
    /// messages (`ProposeSet`, `Validation`, `Manifests`, `StatusChange`,
    /// `ValidatorListCollection`, `Endpoints`) are routed to the priority lane so bulk
    /// traffic (`Transaction`, `LedgerData`, `GetLedger`, `HaveTransactionSet`, etc.)
    /// cannot cause head-of-line blocking.
    #[must_use]
    pub fn is_priority(&self) -> bool {
        match self {
            Self::PeerConnected(_) | Self::PeerDisconnected { .. } => true,
            Self::Message { message, .. } => matches!(
                message,
                PeerMessage::ProposeSet(_)
                    | PeerMessage::Validation(_)
                    | PeerMessage::Manifests(_)
                    | PeerMessage::StatusChange(_)
                    | PeerMessage::ValidatorListCollection(_)
                    | PeerMessage::Endpoints(_)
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
}

/// Internal three-lane sender splitting priority consensus/control events, ledger-data
/// replies, and low-priority bulk traffic (`Transaction`, `GetLedger`, etc.).
#[derive(Debug, Clone)]
pub(crate) struct OverlayEventSender {
    priority_tx: mpsc::Sender<OverlayEvent>,
    data_tx: mpsc::Sender<OverlayEvent>,
    bulk_tx: mpsc::Sender<OverlayEvent>,
}

impl OverlayEventSender {
    pub(crate) fn channel(
        priority_capacity: usize,
        bulk_capacity: usize,
    ) -> (Self, OverlayEventReceiver) {
        let (priority_tx, priority_rx) = mpsc::channel(priority_capacity);
        let (data_tx, data_rx) = mpsc::channel(priority_capacity);
        let (bulk_tx, bulk_rx) = mpsc::channel(bulk_capacity);
        (
            Self {
                priority_tx,
                data_tx,
                bulk_tx,
            },
            OverlayEventReceiver {
                priority_rx,
                data_rx,
                bulk_rx,
                priority_closed: false,
                data_closed: false,
                bulk_closed: false,
            },
        )
    }

    pub(crate) fn sender_for(&self, event: &OverlayEvent) -> &mpsc::Sender<OverlayEvent> {
        if event.is_priority() {
            &self.priority_tx
        } else if event.is_data_lane() {
            &self.data_tx
        } else {
            &self.bulk_tx
        }
    }
}

/// Three-lane receiver for [`OverlayEvent`]s returned by [`crate::OverlayManager::start`].
///
/// Always drains consensus-critical and peer-lifecycle events (the priority lane) first,
/// then requested ledger/TxSet data (`LedgerData`, `HaveTransactionSet`), and finally
/// bulk traffic (`Transaction`, `GetLedger`, etc.).
#[derive(Debug)]
pub struct OverlayEventReceiver {
    priority_rx: mpsc::Receiver<OverlayEvent>,
    data_rx: mpsc::Receiver<OverlayEvent>,
    bulk_rx: mpsc::Receiver<OverlayEvent>,
    priority_closed: bool,
    data_closed: bool,
    bulk_closed: bool,
}

impl OverlayEventReceiver {
    /// Receives the next [`OverlayEvent`], strictly preferring the priority lane over
    /// the data lane and the data lane over the bulk lane whenever multiple lanes have
    /// ready events.
    ///
    /// Returns `None` once all lanes have closed and been completely drained.
    /// This method is cancel-safe and may be used directly inside `tokio::select!`.
    pub async fn recv(&mut self) -> Option<OverlayEvent> {
        // Fast path: drain already-queued higher-priority lanes before polling lower ones.
        if !self.priority_closed {
            match self.priority_rx.try_recv() {
                Ok(ev) => return Some(ev),
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.priority_closed = true;
                }
            }
        }
        if !self.data_closed {
            match self.data_rx.try_recv() {
                Ok(ev) => return Some(ev),
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.data_closed = true;
                }
            }
        }

        loop {
            if self.priority_closed && self.data_closed && self.bulk_closed {
                return None;
            }
            tokio::select! {
                biased;
                ev = self.priority_rx.recv(), if !self.priority_closed => match ev {
                    Some(ev) => return Some(ev),
                    None => self.priority_closed = true,
                },
                ev = self.data_rx.recv(), if !self.data_closed => match ev {
                    Some(ev) => return Some(ev),
                    None => self.data_closed = true,
                },
                ev = self.bulk_rx.recv(), if !self.bulk_closed => match ev {
                    Some(ev) => return Some(ev),
                    None => self.bulk_closed = true,
                },
            }
        }
    }

    /// Attempts to receive the next queued [`OverlayEvent`] without blocking,
    /// draining the priority lane before the data lane and the data lane before the bulk lane.
    pub fn try_recv(&mut self) -> Result<OverlayEvent, mpsc::error::TryRecvError> {
        if !self.priority_closed {
            match self.priority_rx.try_recv() {
                Ok(ev) => return Ok(ev),
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.priority_closed = true;
                }
            }
        }
        if !self.data_closed {
            match self.data_rx.try_recv() {
                Ok(ev) => return Ok(ev),
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.data_closed = true;
                }
            }
        }
        if !self.bulk_closed {
            match self.bulk_rx.try_recv() {
                Ok(ev) => return Ok(ev),
                Err(mpsc::error::TryRecvError::Empty) => {
                    return Err(mpsc::error::TryRecvError::Empty);
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.bulk_closed = true;
                }
            }
        }
        if self.priority_closed && self.data_closed && self.bulk_closed {
            Err(mpsc::error::TryRecvError::Disconnected)
        } else {
            Err(mpsc::error::TryRecvError::Empty)
        }
    }

    /// Closes all underlying lanes, preventing further events from being enqueued
    /// while still allowing already-buffered events to be drained.
    pub fn close(&mut self) {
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

/// Per-peer rate limiter for unauthenticated control messages (`TMStatusChange`,
/// `TMEndpoints`) so a single peer cannot starve the priority lane while preserving
/// strict in-order delivery of legitimate status updates for validator peer sync.
#[derive(Debug, Default)]
struct PeerControlLimiter {
    status_window: Option<(Instant, u32)>,
    endpoints_window: Option<(Instant, u32)>,
    manifests_window: Option<(Instant, u32)>,
    vl_window: Option<(Instant, u32)>,
}

impl PeerControlLimiter {
    fn check(slot: &mut Option<(Instant, u32)>, max_per_window: u32, window: Duration) -> bool {
        let now = Instant::now();
        match slot {
            Some((start, count)) if now.duration_since(*start) < window => {
                if *count >= max_per_window {
                    return false;
                }
                *count += 1;
                true
            }
            _ => {
                *slot = Some((now, 1));
                true
            }
        }
    }

    fn allow_status_change(&mut self) -> bool {
        Self::check(&mut self.status_window, 16, Duration::from_secs(2))
    }

    fn allow_endpoints(&mut self) -> bool {
        Self::check(&mut self.endpoints_window, 4, Duration::from_secs(10))
    }

    fn allow_manifests(&mut self) -> bool {
        Self::check(&mut self.manifests_window, 8, Duration::from_secs(10))
    }

    fn allow_validator_list_collection(&mut self) -> bool {
        Self::check(&mut self.vl_window, 4, Duration::from_secs(10))
    }
}

/// Internal handle to an active peer session.
#[derive(Debug, Clone)]
pub(crate) struct PeerHandle {
    info: Arc<RwLock<PeerInfo>>,
    write_tx: mpsc::Sender<Bytes>,
    shutdown_tx: watch::Sender<bool>,
}

impl PeerHandle {
    pub(crate) fn snapshot(&self) -> PeerInfo {
        self.info.read().expect("peer info lock poisoned").clone()
    }

    pub(crate) fn try_send_bytes(&self, frame: Bytes) -> Result<(), OverlayError> {
        self.write_tx.try_send(frame).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => OverlayError::WriteQueueFull,
            mpsc::error::TrySendError::Closed(_) => OverlayError::ChannelClosed,
        })
    }

    pub(crate) fn write_sender(&self) -> mpsc::Sender<Bytes> {
        self.write_tx.clone()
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
pub(crate) struct SeenPeers {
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

    pub(crate) fn contains(&self, peer_id: PeerId) -> bool {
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

    fn known_peers(&self, hash: &[u8; 32]) -> SeenPeers {
        self.current
            .get(hash)
            .or_else(|| self.previous.get(hash))
            .copied()
            .unwrap_or_default()
    }

    #[cfg(test)]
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
#[derive(Debug)]
pub(crate) struct TxDedupFilter {
    shards: [std::sync::Mutex<RotatingTxMap>; TX_DEDUP_SHARDS],
    dropped_duplicates: AtomicU64,
}

impl TxDedupFilter {
    pub(crate) fn new(total_capacity: usize) -> Self {
        let shard_cap = (total_capacity / TX_DEDUP_SHARDS).max(2);
        let shards = std::array::from_fn(|_| std::sync::Mutex::new(RotatingTxMap::new(shard_cap)));
        Self {
            shards,
            dropped_duplicates: AtomicU64::new(0),
        }
    }

    /// Checks whether `tx_hash` has already been seen; if new, records it (along with
    /// `peer_id`) and returns `true`. If already seen, still records `peer_id` for
    /// outbound relay suppression, increments the dropped-duplicate counter, and returns `false`.
    pub(crate) fn check_and_insert_from(&self, tx_hash: [u8; 32], peer_id: PeerId) -> bool {
        let shard_idx = (tx_hash[0] as usize) & (TX_DEDUP_SHARDS - 1);
        let is_new = self.shards[shard_idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tx_hash, Some(peer_id));
        if !is_new {
            self.dropped_duplicates.fetch_add(1, Ordering::Relaxed);
        }
        is_new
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
    pub(crate) fn mark_seen(&self, tx_hash: [u8; 32]) {
        let shard_idx = (tx_hash[0] as usize) & (TX_DEDUP_SHARDS - 1);
        let _ = self.shards[shard_idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tx_hash, None);
    }

    /// Returns the set of peers already known to hold `tx_hash`.
    pub(crate) fn known_peers(&self, tx_hash: &[u8; 32]) -> SeenPeers {
        let shard_idx = (tx_hash[0] as usize) & (TX_DEDUP_SHARDS - 1);
        self.shards[shard_idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .known_peers(tx_hash)
    }

    /// Returns the total number of duplicate inbound transactions dropped at the peer edge.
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
    pub(crate) event_tx: OverlayEventSender,
    pub(crate) table: Arc<RwLock<PeerTable>>,
    pub(crate) pings_sent: Arc<AtomicU64>,
    pub(crate) manager_shutdown_rx: watch::Receiver<bool>,
    pub(crate) verify_consensus_signatures: bool,
    pub(crate) tx_dedup: Option<Arc<TxDedupFilter>>,
    pub(crate) trusted_signers: Arc<std::sync::RwLock<Option<std::collections::HashSet<Vec<u8>>>>>,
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
    let (write_tx, write_rx) = mpsc::channel::<Bytes>(args.write_queue_capacity.max(8));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (ready_tx, ready_rx) = oneshot::channel();

    let handle = PeerHandle {
        info: Arc::clone(&info),
        write_tx: write_tx.clone(),
        shutdown_tx,
    };

    let join = tokio::spawn(run_peer_session(
        args.peer_id,
        args.handshake.public_key,
        args.stream,
        args.leftover,
        args.ping_interval,
        args.ping_timeout,
        info,
        write_tx,
        write_rx,
        shutdown_rx,
        args.manager_shutdown_rx,
        ready_rx,
        args.event_tx,
        args.table,
        args.verify_consensus_signatures,
        args.tx_dedup,
        args.trusted_signers,
        args.pings_sent,
    ));

    (handle, initial_info, ready_tx, join)
}

const WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const MIN_VALIDATION_WIRE_BYTES: usize = 50;

#[allow(clippy::too_many_arguments)]
async fn run_peer_session<S>(
    peer_id: PeerId,
    public_key: NodePublicKey,
    stream: S,
    mut read_buf: BytesMut,
    ping_interval: Duration,
    ping_timeout: Duration,
    info: Arc<RwLock<PeerInfo>>,
    write_tx: mpsc::Sender<Bytes>,
    mut write_rx: mpsc::Receiver<Bytes>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut manager_shutdown_rx: watch::Receiver<bool>,
    ready_rx: oneshot::Receiver<()>,
    event_tx: OverlayEventSender,
    table: Arc<RwLock<PeerTable>>,
    verify_consensus_signatures: bool,
    tx_dedup: Option<Arc<TxDedupFilter>>,
    trusted_signers: Arc<std::sync::RwLock<Option<std::collections::HashSet<Vec<u8>>>>>,
    pings_sent: Arc<AtomicU64>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    if ready_rx.await.is_err() {
        return;
    }
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut writer_shutdown_rx = shutdown_rx.clone();
    let mut writer_mgr_shutdown_rx = manager_shutdown_rx.clone();
    let (writer_done_tx, mut writer_done_rx) = oneshot::channel::<&'static str>();

    let writer_task = tokio::spawn(async move {
        let mut exit_reason: Option<&'static str> = None;
        loop {
            if *writer_shutdown_rx.borrow() || *writer_mgr_shutdown_rx.borrow() {
                break;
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
                maybe_frame = write_rx.recv() => {
                    let Some(frame) = maybe_frame else {
                        break;
                    };
                    let write_res = tokio::time::timeout(WRITE_TIMEOUT, async {
                        const MAX_COALESCED_FRAMES: usize = 64;
                        const MAX_COALESCED_BYTES: usize = 512 * 1024;
                        writer.write_all(&frame).await?;
                        let mut frames = 1usize;
                        let mut bytes = frame.len();
                        // Coalesce immediately available frames up to a bounded batch before flushing
                        // so sustained traffic cannot trigger spurious WRITE_TIMEOUT disconnects.
                        while frames < MAX_COALESCED_FRAMES && bytes < MAX_COALESCED_BYTES {
                            let Ok(next) = write_rx.try_recv() else {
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
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => {
                            exit_reason = Some("write error");
                            break;
                        }
                        Err(_) => {
                            exit_reason = Some("write timeout");
                            break;
                        }
                    }
                }
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), writer.shutdown()).await;
        if let Some(reason) = exit_reason {
            let _ = writer_done_tx.send(reason);
        }
    });

    let mut pending_ping: Option<(u32, Instant)> = None;
    let mut control_limiter = PeerControlLimiter::default();
    let mut read_buf_oversized = read_buf.capacity() > 1024 * 1024;
    let mut last_ping_sent: Option<Instant> = None;
    let tick_period = compute_tick_period(ping_interval, ping_timeout);
    let mut ticker = tokio::time::interval(tick_period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate first tick so we wait one interval before the first ping.
    let _ = ticker.tick().await;

    let disconnect_reason: String;

    // Process any coalesced frames already buffered during the HTTP Upgrade read.
    if let Err(reason) = process_buffered_frames(
        peer_id,
        public_key,
        &mut read_buf,
        &mut read_buf_oversized,
        &mut pending_ping,
        &mut control_limiter,
        &info,
        &write_tx,
        &event_tx,
        &table,
        &pings_sent,
        &mut shutdown_rx,
        &mut manager_shutdown_rx,
        verify_consensus_signatures,
        tx_dedup.as_deref(),
        &trusted_signers,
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
            &mut shutdown_rx,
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
            read_res = reader.read_buf(&mut read_buf) => {
                match read_res {
                    Ok(0) => {
                        disconnect_reason = "peer closed connection".to_owned();
                        break;
                    }
                    Ok(_) => {
                        if let Err(reason) = process_buffered_frames(
                            peer_id,
                            public_key,
                            &mut read_buf,
                            &mut read_buf_oversized,
                            &mut pending_ping,
                            &mut control_limiter,
                            &info,
                            &write_tx,
                            &event_tx,
                            &table,
                            &pings_sent,
                            &mut shutdown_rx,
                            &mut manager_shutdown_rx,
                            verify_consensus_signatures,
                            tx_dedup.as_deref(),
                            &trusted_signers,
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
        &mut shutdown_rx,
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
    shutdown_rx: &mut watch::Receiver<bool>,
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
        Some(shutdown_rx),
        manager_shutdown_rx,
        true,
    )
    .await;
}

/// Reserves a slot in the appropriate lane of `event_tx` (priority vs bulk) and sends
/// `event`, cancelling immediately if either shutdown watch fires. If `try_on_shutdown`
/// is true, attempts a non-blocking `try_send` when cancelled by shutdown. Returns `true`
/// if `event` was sent.
pub(crate) async fn send_event_or_shutdown(
    event_tx: &OverlayEventSender,
    event: OverlayEvent,
    mut peer_shutdown_rx: Option<&mut watch::Receiver<bool>>,
    manager_shutdown_rx: &mut watch::Receiver<bool>,
    try_on_shutdown: bool,
) -> bool {
    let lane_tx = event_tx.sender_for(&event);
    let mut event = Some(event);
    loop {
        let peer_down = peer_shutdown_rx.as_deref().is_some_and(|rx| *rx.borrow());
        if peer_down || *manager_shutdown_rx.borrow() {
            if try_on_shutdown {
                if let Some(ev) = event.take() {
                    return lane_tx.try_send(ev).is_ok();
                }
            }
            return false;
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
                    if try_on_shutdown {
                        if let Some(ev) = event.take() {
                            return lane_tx.try_send(ev).is_ok();
                        }
                    }
                    return false;
                }
            }
            changed = manager_shutdown_rx.changed() => {
                if changed.is_err() || *manager_shutdown_rx.borrow() {
                    if try_on_shutdown {
                        if let Some(ev) = event.take() {
                            return lane_tx.try_send(ev).is_ok();
                        }
                    }
                    return false;
                }
            }
            permit = lane_tx.reserve() => {
                if let Ok(permit) = permit {
                    if let Some(ev) = event.take() {
                        permit.send(ev);
                        return true;
                    }
                }
                return false;
            }
        }
    }
}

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
    event_tx: &OverlayEventSender,
    table: &Arc<RwLock<PeerTable>>,
    pings_sent: &AtomicU64,
    shutdown_rx: &mut watch::Receiver<bool>,
    manager_shutdown_rx: &mut watch::Receiver<bool>,
    verify_consensus_signatures: bool,
    tx_dedup: Option<&TxDedupFilter>,
    trusted_signers: &std::sync::RwLock<Option<std::collections::HashSet<Vec<u8>>>>,
) -> Result<(), String> {
    loop {
        if *shutdown_rx.borrow() || *manager_shutdown_rx.borrow() {
            return Err("local shutdown".to_owned());
        }
        *read_buf_oversized |= read_buf.capacity() > 1024 * 1024;
        let decoded = match try_decode_frame(read_buf) {
            Ok(Some(frame)) => frame,
            Ok(None) => {
                if *read_buf_oversized && read_buf.len() <= 64 * 1024 {
                    let mut fresh = BytesMut::with_capacity(64 * 1024);
                    fresh.extend_from_slice(read_buf);
                    *read_buf = fresh;
                    *read_buf_oversized = false;
                }
                return Ok(());
            }
            Err(e) => return Err(format!("frame error: {e}")),
        };

        let (msg_type, payload) = decoded;
        let mut msg = match PeerMessage::decode(msg_type, &payload) {
            Ok(m) => m,
            Err(e) => return Err(format!("decode error for {}: {e}", msg_type.name())),
        };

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
                        if ping.seq == Some(expected_seq) || ping.seq.is_none() {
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
                if !control_limiter.allow_status_change() {
                    tracing::trace!(%peer_id, "rate-limiting excess TMStatusChange at peer edge");
                    continue;
                }
                let local_seq = table.read().ok().and_then(|t| t.local_ledger_seq);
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
            PeerMessage::Endpoints(_) => {
                if !control_limiter.allow_endpoints() {
                    tracing::trace!(%peer_id, "rate-limiting excess TMEndpoints at peer edge");
                    continue;
                }
            }
            PeerMessage::Manifests(_) => {
                if !control_limiter.allow_manifests() {
                    tracing::trace!(%peer_id, "rate-limiting excess TMManifests at peer edge");
                    continue;
                }
            }
            PeerMessage::ValidatorListCollection(_) => {
                if !control_limiter.allow_validator_list_collection() {
                    tracing::trace!(
                        %peer_id,
                        "rate-limiting excess TMValidatorListCollection at peer edge"
                    );
                    continue;
                }
            }
            PeerMessage::Transaction(tx) => {
                if let Some(dedup) = tx_dedup {
                    let tx_id = tx.transaction_id();
                    if !dedup.check_and_insert_from(tx_id.0, peer_id) {
                        tracing::trace!(
                            %peer_id,
                            %tx_id,
                            "dropping duplicate TMTransaction at peer edge"
                        );
                        continue;
                    }
                }
            }
            PeerMessage::Transactions(batch) => {
                if let Some(dedup) = tx_dedup {
                    let before = batch.transactions.len();
                    batch
                        .transactions
                        .retain(|tx| dedup.check_and_insert_from(tx.transaction_id().0, peer_id));
                    let dropped = before - batch.transactions.len();
                    if dropped > 0 {
                        tracing::trace!(
                            %peer_id,
                            dropped,
                            remaining = batch.transactions.len(),
                            "filtered duplicate transactions from TMTransactions batch at peer edge"
                        );
                    }
                    if before > 0 && batch.transactions.is_empty() {
                        continue;
                    }
                }
            }
            PeerMessage::ProposeSet(prop) if verify_consensus_signatures => {
                let trusted = trusted_signers.read().ok().is_none_or(|g| {
                    g.as_ref()
                        .is_none_or(|set| set.contains(&prop.node_pub_key))
                });
                if !trusted {
                    continue;
                }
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
            PeerMessage::Validation(val) if verify_consensus_signatures => {
                if val.validation.len() < MIN_VALIDATION_WIRE_BYTES {
                    tracing::debug!(
                        %peer_id,
                        len = val.validation.len(),
                        "dropping short TMValidation at peer edge"
                    );
                    continue;
                }
                let verify_res = {
                    let guard = trusted_signers.read().ok();
                    let filter = guard.as_deref().and_then(Option::as_ref);
                    val.verify_signature_if_trusted(filter)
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
            }
            _ => {}
        }

        if !send_event_or_shutdown(
            event_tx,
            OverlayEvent::Message {
                peer_id,
                public_key,
                message: msg,
            },
            Some(shutdown_rx),
            manager_shutdown_rx,
            false,
        )
        .await
        {
            if *shutdown_rx.borrow() || *manager_shutdown_rx.borrow() {
                return Err("local shutdown".to_owned());
            }
            return Err("overlay event channel closed".to_owned());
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
            .try_send(make_tx_event(pk, 99))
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
            message: PeerMessage::Manifests(TMManifests {
                list: Vec::new(),
                history: None,
            }),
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
        assert!(OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk,
            message: PeerMessage::ValidatorListCollection(TMValidatorListCollection {
                version: 2,
                manifest: Vec::new(),
                blobs: Vec::new(),
            }),
        }
        .is_priority());
        assert!(OverlayEvent::Message {
            peer_id: PeerId(1),
            public_key: pk,
            message: PeerMessage::Endpoints(TMEndpoints {
                version: 2,
                endpoints_v2: Vec::new(),
            }),
        }
        .is_priority());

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
        tx.sender_for(&bulk).try_send(bulk.clone()).unwrap();
        tx.sender_for(&prio).try_send(prio.clone()).unwrap();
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
        let mut limiter = PeerControlLimiter::default();
        let mut oversized = false;
        process_buffered_frames(
            peer_id,
            peer_pk,
            &mut buf,
            &mut oversized,
            &mut pending_ping,
            &mut limiter,
            &info,
            &write_tx,
            &event_tx,
            &table,
            &pings_sent,
            &mut peer_sd_rx,
            &mut mgr_sd_rx,
            true,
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
        let mut limiter1 = PeerControlLimiter::default();
        let mut oversized1 = false;
        process_buffered_frames(
            PeerId(1),
            pk1,
            &mut buf1,
            &mut oversized1,
            &mut ping1,
            &mut limiter1,
            &info1,
            &wtx1,
            &event_tx,
            &table,
            &pings_sent,
            &mut psd1_rx,
            &mut msd_rx,
            true,
            Some(&dedup),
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
        process_buffered_frames(
            PeerId(2),
            pk2,
            &mut buf2,
            &mut oversized2,
            &mut ping2,
            &mut limiter2,
            &info2,
            &wtx2,
            &event_tx,
            &table,
            &pings_sent,
            &mut psd2_rx,
            &mut msd_rx,
            true,
            Some(&dedup),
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
}
