//! Async Tokio peer state machine, ping/pong keepalive, and framed I/O session loop.

use core::fmt;
use std::collections::HashMap;
use std::net::SocketAddr;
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

#[derive(Debug)]
pub(crate) struct PeerTable {
    pub(crate) next_id: u64,
    pub(crate) by_id: HashMap<PeerId, PeerHandle>,
    pub(crate) by_pubkey: HashMap<NodePublicKey, PeerId>,
    pub(crate) accepting_inbound: usize,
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
            local_closed_ledger: closed,
            local_previous_ledger: previous,
            local_ledger_seq: seq,
        }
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
    pub(crate) event_tx: mpsc::Sender<OverlayEvent>,
    pub(crate) table: Arc<RwLock<PeerTable>>,
    pub(crate) manager_shutdown_rx: watch::Receiver<bool>,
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
    ));

    (handle, initial_info, ready_tx, join)
}

const WRITE_TIMEOUT: Duration = Duration::from_secs(15);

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
    event_tx: mpsc::Sender<OverlayEvent>,
    table: Arc<RwLock<PeerTable>>,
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
                        writer.write_all(&frame).await?;
                        // Coalesce immediately available frames before flushing.
                        while let Ok(next) = write_rx.try_recv() {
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
        &mut pending_ping,
        &info,
        &write_tx,
        &event_tx,
        &table,
        &mut shutdown_rx,
        &mut manager_shutdown_rx,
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
                            &mut pending_ping,
                            &info,
                            &write_tx,
                            &event_tx,
                            &table,
                            &mut shutdown_rx,
                            &mut manager_shutdown_rx,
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
    event_tx: &mpsc::Sender<OverlayEvent>,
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

/// Reserves a slot in `event_tx` and sends `event`, cancelling immediately if either
/// shutdown watch fires. If `try_on_shutdown` is true, attempts a non-blocking `try_send`
/// when cancelled by shutdown. Returns `true` if `event` was sent.
pub(crate) async fn send_event_or_shutdown(
    event_tx: &mpsc::Sender<OverlayEvent>,
    event: OverlayEvent,
    mut peer_shutdown_rx: Option<&mut watch::Receiver<bool>>,
    manager_shutdown_rx: &mut watch::Receiver<bool>,
    try_on_shutdown: bool,
) -> bool {
    let mut event = Some(event);
    loop {
        let peer_down = peer_shutdown_rx
            .as_deref()
            .is_some_and(|rx| *rx.borrow());
        if peer_down || *manager_shutdown_rx.borrow() {
            if try_on_shutdown {
                if let Some(ev) = event.take() {
                    return event_tx.try_send(ev).is_ok();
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
                            return event_tx.try_send(ev).is_ok();
                        }
                    }
                    return false;
                }
            }
            changed = manager_shutdown_rx.changed() => {
                if changed.is_err() || *manager_shutdown_rx.borrow() {
                    if try_on_shutdown {
                        if let Some(ev) = event.take() {
                            return event_tx.try_send(ev).is_ok();
                        }
                    }
                    return false;
                }
            }
            permit = event_tx.reserve() => {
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
    pending_ping: &mut Option<(u32, Instant)>,
    info: &Arc<RwLock<PeerInfo>>,
    write_tx: &mpsc::Sender<Bytes>,
    event_tx: &mpsc::Sender<OverlayEvent>,
    table: &Arc<RwLock<PeerTable>>,
    shutdown_rx: &mut watch::Receiver<bool>,
    manager_shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), String> {
    loop {
        if *shutdown_rx.borrow() || *manager_shutdown_rx.borrow() {
            return Err("local shutdown".to_owned());
        }
        let decoded = match try_decode_frame(read_buf) {
            Ok(Some(frame)) => frame,
            Ok(None) => return Ok(()),
            Err(e) => return Err(format!("frame error: {e}")),
        };

        let (msg_type, payload) = decoded;
        let msg = match PeerMessage::decode(msg_type, &payload) {
            Ok(m) => m,
            Err(e) => return Err(format!("decode error for {}: {e}", msg_type.name())),
        };

        match &msg {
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
                    let _ = write_tx.try_send(frame.freeze());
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
