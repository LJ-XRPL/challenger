//! Async Tokio [`OverlayManager`] and [`OverlayHandle`] for P2P peer management,
//! broadcasts, and ledger synchronization.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use xrpl_crypto::{Hash256, KeyType, NodePrivateKey, NodePublicKey};

use crate::error::OverlayError;
use crate::handshake::{
    encode_base64, peek_is_crawl_request, perform_outbound_handshake, read_inbound_request,
    write_crawl_response, write_inbound_upgrade_response, write_service_unavailable,
    HandshakeConfig, InboundRequest, ProtocolVersion, DEFAULT_MAX_CLOCK_SKEW_SECS,
    DEFAULT_MAX_HEADER_BYTES,
};
use crate::messages::{
    PeerMessage, TMGetLedger, TMLedgerData, TMProposeSet, TMStatusChange, TMTransaction,
    TMValidation,
};
use crate::peer::{
    create_and_spawn_peer, is_global_budget_exempt, is_priority_outbound, record_tx_for_txrr2,
    record_txs_for_txrr2, unmark_tx_for_txrr2, GossipStats, GossipStatsSnapshot,
    OverlayEventReceiver, OverlayEventSender, PeerDirection, PeerHandle, PeerId, PeerInfo,
    PeerSessionArgs, PeerTable, RecentTxCache, SeenPeers, SharedConsensusDedup, TxDedupFilter,
    DEFAULT_MAX_TX_ADMIT_PER_SEC, DEFAULT_TX_BATCH_LINGER, DEFAULT_TX_DEDUP_CAPACITY,
    HIGH_TPS_TXRR2_RECENT_TX_CACHE_CAP, HIGH_TPS_TXRR2_RECENT_TX_CACHE_MAX_BYTES,
    TXRR2_RECENT_TX_CACHE_CAP, TXRR2_RECENT_TX_MAX_ENTRY_BYTES,
};
use crate::tls::{
    accept_tls, connect_tls, looks_like_tls_client_hello, PeerStream, TlsMaterial, TransportMode,
};

/// Default maximum number of `txrr2=1` peers to eager-push full transactions to
/// (2 lowest-RTT + 2 rotated/other active peers); remaining `txrr2=1` peers receive
/// lazy `TMHaveShortTxs` announcements.
const TXRR2_EAGER_PUSH_K: usize = 4;

/// Default maximum number of peers to forward a relayed `TMTransaction` to.
///
/// In a well-connected XRPL mesh (10–32 peers/node), a fan-out of 8 reaches thousands of
/// nodes in 3–4 hops while cutting outbound transaction gossip bandwidth by ~65–75%.
/// Set `OverlayConfig::tx_relay_fanout` to `0` to disable the cap.
pub const DEFAULT_TX_RELAY_FANOUT: usize = 8;

/// Outcome of relaying a transaction across connected peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxRelayOutcome {
    /// Number of peers eager-pushed the full transaction.
    pub sent: usize,
    /// Number of `txrr2=1` peers queued a compact short-ID announcement.
    pub announced: usize,
    /// `true` when at least one non-excluded peer is connected and every connected
    /// non-excluded peer is already recorded in `TxDedupFilter` as holding this tx.
    pub all_peers_already_have: bool,
}

/// Configuration for [`OverlayManager::start`].
#[derive(Debug, Clone)]
pub struct OverlayConfig {
    /// Local node Secp256k1 public key (`n9...`).
    pub node_public_key: NodePublicKey,
    /// Local node private key.
    pub node_private_key: NodePrivateKey,
    /// Socket address to bind the TCP overlay listener (`127.0.0.1:0` for ephemeral tests).
    pub listen_addr: SocketAddr,
    /// Optional XRPL network ID enforced during handshakes.
    pub network_id: Option<u32>,
    /// Maximum simultaneous connected peers (default `32`).
    pub max_peers: usize,
    /// Optional cap on simultaneous inbound peers. When `None` and `max_peers >= 4`,
    /// 25% of `max_peers` slots are reserved for outbound connections to prevent
    /// inbound eclipse starvation.
    pub max_inbound_peers: Option<usize>,
    /// Maximum simultaneous inbound peers from a single non-loopback IP (default `2`).
    pub max_inbound_per_ip: usize,
    /// Timeout for TCP dial + HTTP/1.1 Upgrade handshake (default `15s`).
    pub handshake_timeout: Duration,
    /// Keepalive `TMPing` send interval (default `60s`).
    pub ping_interval: Duration,
    /// Keepalive `PtPong` timeout (default `60s`).
    pub ping_timeout: Duration,
    /// Per-peer outbound frame queue capacity (default `256`).
    pub write_queue_capacity: usize,
    /// Maximum total queued outbound bulk bytes per peer (default `16 MiB`).
    pub write_queue_max_bytes: usize,
    /// Maximum total queued outbound bulk bytes across all peers (default `128 MiB`).
    pub global_write_queue_max_bytes: usize,
    /// Per-lane capacity of the two-lane [`OverlayEventReceiver`] returned by
    /// [`OverlayManager::start`] (default `1024` for priority and `1024` for bulk).
    pub event_channel_capacity: usize,
    /// Local closed ledger hash advertised in handshake headers.
    pub closed_ledger: Option<Hash256>,
    /// Local previous ledger hash advertised in handshake headers.
    pub previous_ledger: Option<Hash256>,
    /// Local closed ledger sequence used for peer tracking state.
    pub closed_ledger_seq: Option<u32>,
    /// Optional explicit 32-byte shared cookie for plaintext connections (overrides the
    /// deterministic TCP cookie derivation). Never used on a TLS connection.
    pub shared_cookie: Option<Hash256>,
    /// `User-Agent` / `Server` string advertised in HTTP Upgrade headers.
    pub user_agent: String,
    /// Maximum tolerated `Network-Time` clock skew in seconds (default `20`).
    pub max_clock_skew_secs: u64,
    /// Supported protocol versions in preference order (default `[XRPL/2.3, XRPL/2.2]`).
    pub supported_versions: Vec<ProtocolVersion>,
    /// Peer transport security mode (`Plain`, `Tls`, or `Auto`; default `Plain`).
    ///
    /// On a TLS connection the session cookie is derived from the TLS Finished messages
    /// and [`OverlayConfig::shared_cookie`] is ignored.
    pub transport_mode: TransportMode,
    /// Whether per-peer reader tasks cryptographically verify incoming `TMProposeSet`
    /// (`PRP\0`) and `TMValidation` (`VAL\0`) signatures in parallel before enqueuing
    /// them onto the priority event lane (default `true`).
    ///
    /// Invalid or malformed signatures are dropped at the peer edge; valid messages are
    /// delivered with `sig_preverified = true`. Diagnostic tools such as `peer-probe`
    /// may disable this to inspect raw invalid frames.
    pub verify_consensus_signatures: bool,
    /// When `true`, drop inbound `TMTransaction` / `TMTransactions` frames at the peer edge
    /// before protobuf decoding or event delivery (default `false`; useful for light clients
    /// that never gossip or execute inbound mempool transactions).
    pub drop_inbound_transactions: bool,
    /// When `true`, drop inbound `TMProposeSet` frames at the peer edge before protobuf decoding
    /// or event delivery (default `false`; useful for headless light clients that only track
    /// quorum validations and proofs).
    pub drop_inbound_proposals: bool,
    /// Total capacity of the shared wire-level transaction deduplication filter across
    /// all peer reader tasks (default `65_536`).
    ///
    /// Duplicate `TMTransaction` and `TMTransactions` entries matching a previously seen
    /// canonical transaction ID (`sha512_half(TXN\0 || raw_transaction)`) are dropped in
    /// the peer reader task before touching overlay channels or the consumer event loop.
    /// Set to `0` to disable wire-level transaction deduplication.
    pub tx_dedup_capacity: usize,
    /// Maximum number of peers to forward a relayed `TMTransaction` to via
    /// [`OverlayHandle::relay_transaction`] (default [`DEFAULT_TX_RELAY_FANOUT`] = `8`).
    ///
    /// Set to `0` to relay to all eligible peers without a fan-out cap.
    pub tx_relay_fanout: usize,
    /// Micro-linger window for coalescing outbound `TMTransaction` relays into a single
    /// `TMTransactions` wire batch per peer (default `5ms`).
    ///
    /// High-priority consensus frames always preempt the linger window immediately, and
    /// single-transaction flushes still emit a compact `TMTransaction` frame. Set to
    /// `Duration::ZERO` to disable linger batching.
    pub tx_batch_linger: Duration,
    /// Whether to advertise and negotiate `txrr2=1` (Adaptive Push-Pull Compact Transaction
    /// Gossip) in `X-Protocol-Ctl` (default `true`).
    pub txrr2_enabled: bool,
    /// Per-peer inbound transaction admission budget per second (default `2_048`).
    /// Sub-second high-TPS networks raise this to support multi-thousand TPS fanout.
    pub max_tx_admit_per_sec: u32,
    /// Enables sub-second high-TPS per-peer bulk write reserves: scales per-peer reserved
    /// byte allowance up to 2 MiB (outbound) / 1 MiB (inbound), instead of Mainnet's 256 KiB
    /// reserve (default `false` for Mainnet parity). Note that the 50% shared inbound bulk
    /// write cap (`inbound_bulk_write_sem`) is always active in both modes.
    pub subsecond_bulk_isolation: bool,
    /// Private peer mode (`[peer_private]`, default `false`).
    ///
    /// When `true`, advertises `Crawl: private` in peer handshakes, omits peer addresses from
    /// 503 redirects/gossip, and rejects `GET /crawl` requests with `403 Forbidden`.
    pub peer_private: bool,
    /// Whether `GET /crawl` is enabled on the peer port (`[crawl]`, default `true`).
    /// Separate from `peer_private` (which controls the `Crawl:` handshake header).
    pub crawl_enabled: bool,
    /// Whether `GET /crawl` includes the `overlay` section (default `true`).
    pub crawl_overlay: bool,
    /// Whether `GET /crawl` includes the `server` section (default `true`).
    pub crawl_server: bool,
    /// Whether `GET /crawl` includes the `unl` section (default `true`).
    pub crawl_unl: bool,
    /// Optional operator domain from `[server_domain]` exposed in `Server-Domain` handshakes
    /// and `GET /crawl` server metadata.
    pub server_domain: Option<String>,
}

/// Live server metadata exposed in the `server` object of `GET /crawl`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CrawlServerInfo {
    /// Human-readable build version (e.g. `"challenger/0.1.0"`).
    pub build_version: String,
    /// Contiguous validated ledger range string (e.g. `"109269464-109271464"` or `"empty"`).
    pub complete_ledgers: String,
    /// Optional operator domain from `[server_domain]` (e.g. `"hub.challenger.sh"`).
    pub server_domain: Option<String>,
    /// Current public server state string (e.g. `"full"`, `"connected"`, `"syncing"`).
    /// Active validator states (`"validating"`, `"proposing"`) must be redacted to `"full"`.
    pub server_state: String,
    /// Latest validated ledger sequence, if any.
    pub validated_seq: Option<u32>,
    /// Latest validated ledger hash (uppercase hex), if any.
    pub validated_hash: Option<String>,
    /// Latest validated ledger close time (Ripple epoch seconds), if any.
    pub validated_close_time: Option<u32>,
    /// Configured UNL validator list publisher site URLs (e.g. `https://vl.ripple.com`).
    pub unl_sites: Vec<String>,
}

impl OverlayConfig {
    /// Creates an [`OverlayConfig`] with `rippled`-compatible defaults.
    #[must_use]
    pub fn new(
        node_public_key: NodePublicKey,
        node_private_key: NodePrivateKey,
        listen_addr: SocketAddr,
    ) -> Self {
        Self {
            node_public_key,
            node_private_key,
            listen_addr,
            network_id: None,
            max_peers: 32,
            max_inbound_peers: None,
            max_inbound_per_ip: 2,
            handshake_timeout: Duration::from_secs(15),
            ping_interval: Duration::from_secs(60),
            ping_timeout: Duration::from_secs(60),
            write_queue_capacity: 256,
            write_queue_max_bytes: crate::peer::DEFAULT_WRITE_QUEUE_MAX_BYTES,
            global_write_queue_max_bytes: crate::peer::DEFAULT_GLOBAL_WRITE_QUEUE_MAX_BYTES,
            event_channel_capacity: 1024,
            closed_ledger: None,
            previous_ledger: None,
            closed_ledger_seq: None,
            shared_cookie: None,
            user_agent: "challenger/0.1.0".to_owned(),
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            supported_versions: vec![ProtocolVersion::V2_3, ProtocolVersion::V2_2],
            transport_mode: TransportMode::Plain,
            verify_consensus_signatures: true,
            drop_inbound_transactions: false,
            drop_inbound_proposals: false,
            tx_dedup_capacity: DEFAULT_TX_DEDUP_CAPACITY,
            tx_relay_fanout: DEFAULT_TX_RELAY_FANOUT,
            tx_batch_linger: DEFAULT_TX_BATCH_LINGER,
            txrr2_enabled: true,
            max_tx_admit_per_sec: crate::peer::DEFAULT_MAX_TX_ADMIT_PER_SEC,
            subsecond_bulk_isolation: false,
            peer_private: false,
            crawl_enabled: true,
            crawl_overlay: true,
            crawl_server: true,
            crawl_unl: true,
            server_domain: None,
        }
    }

    fn effective_max_inbound_peers(&self) -> usize {
        match self.max_inbound_peers {
            Some(cap) => cap.min(self.max_peers),
            None => {
                if self.max_peers >= 4 {
                    self.max_peers.saturating_sub(self.max_peers / 4).max(1)
                } else {
                    self.max_peers
                }
            }
        }
    }

    fn handshake_config(
        &self,
        closed_ledger: Option<Hash256>,
        previous_ledger: Option<Hash256>,
    ) -> HandshakeConfig {
        HandshakeConfig {
            local_public_key: self.node_public_key,
            local_private_key: self.node_private_key.clone(),
            network_id: self.network_id,
            shared_cookie: self.shared_cookie,
            closed_ledger,
            previous_ledger,
            supported_versions: self.supported_versions.clone(),
            user_agent: self.user_agent.clone(),
            local_network_time: None,
            max_clock_skew_secs: self.max_clock_skew_secs,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            instance_cookie: 1,
            txrr2_enabled: self.txrr2_enabled,
            crawl_public: !self.peer_private,
            server_domain: self.server_domain.clone(),
        }
    }
}

type PendingIpCounts = Arc<StdMutex<HashMap<IpAddr, usize>>>;

/// Orders legacy non-`txrr2` peers for eager transaction push without truncating,
/// so callers can stop after `fanout` successful sends while falling back on `WriteQueueFull`.
///
/// When `fanout > 0` and inbound peers exist, reserves up to `(fanout / 4).max(1)` rotating
/// inbound slots (paired with up to `fanout - inbound_reserved` rotating outbound slots) in
/// the primary `..fanout` prefix, followed by the remaining outbound and inbound candidates
/// as fallback.
fn select_legacy_relay_peers<T>(
    peers: &mut Vec<(PeerId, PeerDirection, T)>,
    fanout: usize,
    rot_seed: usize,
) {
    peers.sort_by_key(|(id, dir, _)| (*dir != PeerDirection::Outbound, *id));
    if fanout == 0 || peers.is_empty() {
        return;
    }
    let outbound_count = peers
        .iter()
        .take_while(|(_, dir, _)| *dir == PeerDirection::Outbound)
        .count();
    let mut inbound = peers.split_off(outbound_count);
    let mut outbound = std::mem::take(peers);

    if !outbound.is_empty() {
        let start = rot_seed % outbound.len();
        outbound.rotate_left(start);
    }
    if !inbound.is_empty() {
        let start = rot_seed % inbound.len();
        inbound.rotate_left(start);
    }

    let inbound_reserved = if inbound.is_empty() {
        0
    } else if outbound.is_empty() {
        fanout.min(inbound.len())
    } else if fanout == 1 {
        0
    } else {
        (fanout / 4).max(1).min(inbound.len())
    };
    let primary_outbound = fanout.saturating_sub(inbound_reserved).min(outbound.len());
    let primary_inbound = fanout.saturating_sub(primary_outbound).min(inbound.len());

    peers.reserve(outbound.len() + inbound.len());
    peers.extend(outbound.drain(..primary_outbound));
    peers.extend(inbound.drain(..primary_inbound));
    peers.extend(outbound);
    peers.extend(inbound);
}

/// Orders `txrr2=1` peers for hybrid eager-push + lazy short-ID announcement without
/// truncating, mirroring [`select_legacy_relay_peers`]:
///
/// - Prioritizes [`PeerDirection::Outbound`] peers ahead of [`PeerDirection::Inbound`] peers
///   so low-RTT inbound peers cannot monopolize eager-push slots.
/// - Within outbound peers, keeps the lowest-RTT `(primary_outbound / 2)` peers first and
///   rotates the remaining outbound peers by `rot_seed`.
/// - Reserves up to `(eager_k / 4).max(1)` rotating inbound slots in the primary `..eager_k`
///   prefix when both outbound and inbound peers exist, followed by remaining outbound peers
///   and remaining inbound peers as fallback on `WriteQueueFull`.
fn select_txrr2_relay_peers<T>(
    peers: &mut Vec<(PeerId, PeerDirection, Option<Duration>, T)>,
    eager_k: usize,
    rot_seed: usize,
) {
    peers.sort_by_key(|(id, dir, latency, _)| {
        (
            *dir != PeerDirection::Outbound,
            latency.unwrap_or(Duration::MAX),
            *id,
        )
    });
    if eager_k == 0 || peers.is_empty() {
        return;
    }
    let outbound_count = peers
        .iter()
        .take_while(|(_, dir, _, _)| *dir == PeerDirection::Outbound)
        .count();
    let mut inbound = peers.split_off(outbound_count);
    let mut outbound = std::mem::take(peers);

    let inbound_reserved = if inbound.is_empty() {
        0
    } else if outbound.is_empty() {
        eager_k.min(inbound.len())
    } else if eager_k == 1 {
        0
    } else {
        (eager_k / 4).max(1).min(inbound.len())
    };
    let primary_outbound = eager_k.saturating_sub(inbound_reserved).min(outbound.len());
    let primary_inbound = eager_k.saturating_sub(primary_outbound).min(inbound.len());

    let low_rtt_out = (primary_outbound / 2).min(outbound.len());
    let rest_out = &mut outbound[low_rtt_out..];
    if !rest_out.is_empty() {
        let start = rot_seed % rest_out.len();
        rest_out.rotate_left(start);
    }
    if !inbound.is_empty() {
        let start = rot_seed % inbound.len();
        inbound.rotate_left(start);
    }

    peers.reserve(outbound.len() + inbound.len());
    peers.extend(outbound.drain(..primary_outbound));
    peers.extend(inbound.drain(..primary_inbound));
    peers.extend(outbound);
    peers.extend(inbound);
}

/// Relays `tx` to `txrr2=1` peers using outbound-first ordering, rotating inbound
/// reservation, and `WriteQueueFull` fallback: if an eager-push candidate's bulk write queue
/// is full, it receives a compact `TMHaveShortTxs` announcement instead and the eager slot
/// rolls over to the next uncongested candidate until `eager_k` full pushes are queued.
fn relay_tx_to_txrr2_peers<H: std::borrow::Borrow<PeerHandle>>(
    txrr2_peers: &mut Vec<(PeerId, PeerDirection, Option<Duration>, H)>,
    tx_hash: Hash256,
    tx: &TMTransaction,
    fanout: usize,
    rot_seed: usize,
) -> (usize, usize) {
    if txrr2_peers.is_empty() {
        return (0, 0);
    }
    let eager_k = if fanout > 0 {
        TXRR2_EAGER_PUSH_K.min(fanout)
    } else {
        TXRR2_EAGER_PUSH_K
    };
    select_txrr2_relay_peers(txrr2_peers, eager_k, rot_seed);
    let mut eager_sent = 0usize;
    let mut announced = 0usize;
    for (_, _, _, handle) in txrr2_peers.iter() {
        let handle = handle.borrow();
        if eager_sent < eager_k {
            match handle.try_send_tx(tx.clone()) {
                Ok(()) => {
                    eager_sent += 1;
                }
                Err(OverlayError::WriteQueueFull) => {
                    if handle.enqueue_short_tx(tx_hash) {
                        announced += 1;
                    }
                }
                Err(_) => {}
            }
        } else if handle.enqueue_short_tx(tx_hash) {
            announced += 1;
        } else if handle.try_send_tx(tx.clone()).is_ok() {
            eager_sent += 1;
        }
    }
    (eager_sent, announced)
}

const CRAWL_GLOBAL_MAX_PER_SEC: u32 = 64;
const CRAWL_PER_IP_MAX_PER_SEC: u32 = 4;
const CRAWL_MAX_ACTIVE_PEERS: usize = 1024;
const CRAWL_CACHE_TTL: Duration = Duration::from_secs(1);

#[derive(Debug)]
struct CrawlRateLimiter {
    window_start: Instant,
    global_count: u32,
    per_ip: HashMap<IpAddr, u32>,
}

impl CrawlRateLimiter {
    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            global_count: 0,
            per_ip: HashMap::new(),
        }
    }

    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        if now.duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.global_count = 0;
            self.per_ip.clear();
        }
        if self.global_count >= CRAWL_GLOBAL_MAX_PER_SEC {
            return false;
        }
        let bucket = normalize_inbound_ip_bucket(ip);
        if !bucket.is_loopback() {
            let count = self.per_ip.entry(bucket).or_insert(0);
            if *count >= CRAWL_PER_IP_MAX_PER_SEC {
                return false;
            }
            *count += 1;
        }
        self.global_count += 1;
        true
    }
}

fn is_public_crawl_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            if v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
            {
                return false;
            }
            // Reject 0.0.0.0/8, CGNAT 100.64.0.0/10, IETF protocol 192.0.0.0/24,
            // benchmark 198.18.0.0/15, and reserved 240.0.0.0/4.
            !(a == 0
                || (a == 100 && (b & 0xC0) == 64)
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b & 0xFE) == 18)
                || a >= 240)
        }
        IpAddr::V6(v6) => {
            // Only allow global unicast 2000::/3, excluding documentation (2001:db8::/32),
            // Teredo (2001::/32), and 6to4 (2002::/16). This automatically rejects loopback,
            // unspecified, multicast, ULA fc00::/7, link-local fe80::/10, deprecated site-local
            // fec0::/10, NAT64 64:ff9b::/96 & 64:ff9b:1::/48, and IPv4-compatible ::/96.
            let segs = v6.segments();
            (segs[0] & 0xE000) == 0x2000
                && !(segs[0] == 0x2001 && segs[1] == 0x0DB8)
                && !(segs[0] == 0x2001 && segs[1] == 0x0000)
                && segs[0] != 0x2002
        }
    }
}

struct CrawlPeerSample {
    public_key: NodePublicKey,
    direction: PeerDirection,
    uptime_secs: u64,
    public_addr: Option<SocketAddr>,
    user_agent: Option<String>,
    complete_ledgers: Option<(u32, u32)>,
}

fn sanitize_crawl_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https://", r)
    } else {
        ("http://", trimmed.strip_prefix("http://")?)
    };
    // Strip query string and fragment to avoid exposing embedded tokens.
    let no_qf = rest.split(['?', '#']).next().unwrap_or("");
    let (authority, path) = match no_qf.find('/') {
        Some(idx) => (&no_qf[..idx], &no_qf[idx..]),
        None => (no_qf, ""),
    };
    // Strip any userinfo (`user:pass@`) before the host.
    let host_port = authority.rsplit('@').next().unwrap_or("");
    if host_port.is_empty() {
        return None;
    }
    Some(format!("{scheme}{host_port}{path}"))
}

fn build_crawl_json(inner: &OverlayInner) -> Arc<str> {
    let now = Instant::now();
    if let Ok(guard) = inner.crawl_cache.lock() {
        if let Some((ts, ref cached)) = *guard {
            if now.duration_since(ts) < CRAWL_CACHE_TTL {
                return Arc::clone(cached);
            }
        }
    }

    // Hold `inner.table.read()` only long enough to copy lightweight peer metadata;
    // perform base64 encoding and JSON serialization outside the lock.
    let (samples, total_peers) = {
        let tbl = inner.table.read().expect("peer table lock poisoned");
        let total = tbl.by_id.len();
        if !inner.config.crawl_overlay {
            (Vec::new(), total)
        } else {
            let cap = inner.config.max_peers.min(CRAWL_MAX_ACTIVE_PEERS);
            let mut out = Vec::with_capacity(total.min(cap));
            for handle in tbl.by_id.values().take(cap) {
                let snap = handle.snapshot();
                let public_addr = (handle.crawl_public() && is_public_crawl_ip(snap.addr.ip()))
                    .then_some(snap.addr);
                let user_agent = snap
                    .user_agent
                    .as_deref()
                    .map(|ua| ua.chars().take(128).collect());
                out.push(CrawlPeerSample {
                    public_key: snap.public_key,
                    direction: snap.direction,
                    uptime_secs: handle.uptime_secs(),
                    public_addr,
                    user_agent,
                    complete_ledgers: handle.complete_ledgers(),
                });
            }
            (out, total)
        }
    };

    let mut root = serde_json::Map::new();

    if inner.config.crawl_overlay {
        let mut active_peers = Vec::with_capacity(samples.len());
        for s in samples {
            let mut obj = serde_json::Map::new();
            obj.insert(
                "public_key".to_owned(),
                serde_json::Value::String(encode_base64(s.public_key.as_bytes())),
            );
            obj.insert(
                "type".to_owned(),
                serde_json::Value::String(match s.direction {
                    PeerDirection::Inbound => "in".to_owned(),
                    PeerDirection::Outbound => "out".to_owned(),
                }),
            );
            obj.insert("uptime".to_owned(), serde_json::Value::from(s.uptime_secs));
            if let Some(addr) = s.public_addr {
                obj.insert(
                    "ip".to_owned(),
                    serde_json::Value::String(addr.ip().to_canonical().to_string()),
                );
                if s.direction == PeerDirection::Outbound {
                    obj.insert("port".to_owned(), serde_json::Value::from(addr.port()));
                }
            }
            if let Some((first, last)) = s.complete_ledgers {
                obj.insert(
                    "complete_ledgers".to_owned(),
                    serde_json::Value::String(format!("{first}-{last}")),
                );
            }
            if let Some(ua) = s.user_agent {
                obj.insert("version".to_owned(), serde_json::Value::String(ua));
            }
            active_peers.push(serde_json::Value::Object(obj));
        }
        root.insert(
            "overlay".to_owned(),
            serde_json::json!({ "active": active_peers }),
        );
    }

    if inner.config.crawl_server {
        let crawl_info = inner
            .crawl_info
            .read()
            .expect("crawl_info lock poisoned")
            .clone();
        let mut server = serde_json::Map::new();
        server.insert(
            "build_version".to_owned(),
            serde_json::Value::String(if crawl_info.build_version.is_empty() {
                inner.config.user_agent.clone()
            } else {
                crawl_info.build_version
            }),
        );
        server.insert(
            "complete_ledgers".to_owned(),
            serde_json::Value::String(if crawl_info.complete_ledgers.is_empty() {
                "empty".to_owned()
            } else {
                crawl_info.complete_ledgers
            }),
        );
        server.insert("load_base".to_owned(), serde_json::Value::from(256u32));
        server.insert("load_factor".to_owned(), serde_json::Value::from(256u32));
        server.insert(
            "load_factor_server".to_owned(),
            serde_json::Value::from(256u32),
        );
        if let Some(net_id) = inner.config.network_id {
            server.insert("network_id".to_owned(), serde_json::Value::from(net_id));
        }
        server.insert("peers".to_owned(), serde_json::Value::from(total_peers));
        server.insert(
            "ports".to_owned(),
            serde_json::json!([
                {
                    "port": inner.local_addr.port().to_string(),
                    "protocol": ["peer"]
                }
            ]),
        );
        server.insert(
            "pubkey_node".to_owned(),
            serde_json::Value::String(inner.config.node_public_key.to_base58()),
        );
        if let Some(domain) = crawl_info
            .server_domain
            .or_else(|| inner.config.server_domain.clone())
        {
            if !domain.is_empty() {
                server.insert(
                    "server_domain".to_owned(),
                    serde_json::Value::String(domain),
                );
            }
        }
        let public_server_state = match crawl_info.server_state.as_str() {
            "" => "disconnected",
            "validating" | "proposing" => "full",
            other => other,
        };
        server.insert(
            "server_state".to_owned(),
            serde_json::Value::String(public_server_state.to_owned()),
        );
        server.insert(
            "uptime".to_owned(),
            serde_json::Value::from(inner.started_at.elapsed().as_secs()),
        );
        if let (Some(seq), Some(hash)) = (crawl_info.validated_seq, crawl_info.validated_hash) {
            let mut vl = serde_json::Map::new();
            if let Some(ct) = crawl_info.validated_close_time {
                vl.insert("close_time".to_owned(), serde_json::Value::from(ct));
            }
            vl.insert("hash".to_owned(), serde_json::Value::String(hash));
            vl.insert("seq".to_owned(), serde_json::Value::from(seq));
            server.insert("validated_ledger".to_owned(), serde_json::Value::Object(vl));
        }
        root.insert("server".to_owned(), serde_json::Value::Object(server));
    }

    if inner.config.crawl_unl {
        let unl_sites: Vec<serde_json::Value> = inner
            .crawl_info
            .read()
            .expect("crawl_info lock poisoned")
            .unl_sites
            .iter()
            .filter_map(|raw| sanitize_crawl_url(raw))
            .map(|uri| serde_json::json!({ "uri": uri }))
            .collect();
        if !unl_sites.is_empty() {
            root.insert(
                "unl".to_owned(),
                serde_json::json!({
                    "validator_sites": unl_sites,
                }),
            );
        }
    }

    root.insert("version".to_owned(), serde_json::Value::from(2u32));
    let serialized: Arc<str> = Arc::from(serde_json::Value::Object(root).to_string());
    if let Ok(mut guard) = inner.crawl_cache.lock() {
        *guard = Some((now, Arc::clone(&serialized)));
    }
    serialized
}

async fn serve_crawl_request<S>(inner: &OverlayInner, stream: &mut S, peer_addr: SocketAddr)
where
    S: tokio::io::AsyncWrite + Unpin,
{
    if inner.config.peer_private || !inner.config.crawl_enabled {
        let _ = write_crawl_response(stream, "403 Forbidden", None).await;
        let _ = stream.shutdown().await;
        return;
    }
    let allowed = inner
        .crawl_limiter
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .allow(peer_addr.ip(), Instant::now());
    if !allowed {
        let _ = write_crawl_response(stream, "429 Too Many Requests", None).await;
        let _ = stream.shutdown().await;
        return;
    }
    let body = build_crawl_json(inner);
    let _ = write_crawl_response(stream, "200 OK", Some(&body)).await;
    let _ = stream.shutdown().await;
}

#[derive(Debug)]
struct OverlayInner {
    config: OverlayConfig,
    local_addr: SocketAddr,
    started_at: Instant,
    tls: Option<TlsMaterial>,
    table: Arc<RwLock<PeerTable>>,
    crawl_info: Arc<RwLock<CrawlServerInfo>>,
    crawl_cache: StdMutex<Option<(Instant, Arc<str>)>>,
    crawl_limiter: StdMutex<CrawlRateLimiter>,
    pings_sent: Arc<AtomicU64>,
    gossip_stats: Arc<GossipStats>,
    inbound_sem: Arc<Semaphore>,
    inbound_bulk_write_sem: Arc<Semaphore>,
    global_bulk_write_sem: Arc<Semaphore>,
    pending_inbound_by_ip: PendingIpCounts,
    event_tx: OverlayEventSender,
    shutdown_tx: watch::Sender<bool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    tx_dedup: Option<Arc<TxDedupFilter>>,
    recent_tx_cache: Option<Arc<RecentTxCache>>,
    trusted_signers: Arc<std::sync::RwLock<Option<std::collections::HashSet<Vec<u8>>>>>,
    consensus_dedup: Arc<SharedConsensusDedup>,
}

/// Entrypoint for starting the async XRPL P2P overlay subsystem.
#[derive(Debug)]
pub struct OverlayManager;

impl OverlayManager {
    /// Binds the TCP overlay listener, spawns the inbound accept loop, and returns an
    /// [`OverlayHandle`] plus a two-lane [`OverlayEventReceiver`] event stream.
    pub async fn start(
        config: OverlayConfig,
    ) -> Result<(OverlayHandle, OverlayEventReceiver), OverlayError> {
        if config.node_public_key.key_type() != KeyType::Secp256k1 {
            return Err(OverlayError::Handshake(
                "OverlayConfig node_public_key must be Secp256k1".to_owned(),
            ));
        }

        let tls = if config.transport_mode != TransportMode::Plain {
            Some(TlsMaterial::generate_ephemeral()?)
        } else {
            None
        };

        let listener = TcpListener::bind(config.listen_addr).await?;
        let local_addr = listener.local_addr()?;

        let lane_capacity = config.event_channel_capacity.max(16);
        let (event_tx, event_rx) = OverlayEventSender::channel(lane_capacity, lane_capacity);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let table = Arc::new(RwLock::new(PeerTable::new(
            config.closed_ledger,
            config.previous_ledger,
            config.closed_ledger_seq,
        )));

        let max_pending_inbound = config.max_peers.clamp(8, 64);
        let global_bulk_write_sem =
            Arc::new(Semaphore::new(config.global_write_queue_max_bytes.max(1)));
        let inbound_bulk_write_sem = Arc::new(Semaphore::new(
            (config.global_write_queue_max_bytes / 2).max(1),
        ));
        let tx_dedup = (config.tx_dedup_capacity > 0)
            .then(|| Arc::new(TxDedupFilter::new(config.tx_dedup_capacity)));
        let recent_tx_cache = if config.txrr2_enabled {
            Some(
                if config.max_tx_admit_per_sec > DEFAULT_MAX_TX_ADMIT_PER_SEC {
                    Arc::new(RecentTxCache::with_limits(
                        HIGH_TPS_TXRR2_RECENT_TX_CACHE_CAP,
                        HIGH_TPS_TXRR2_RECENT_TX_CACHE_MAX_BYTES,
                        TXRR2_RECENT_TX_MAX_ENTRY_BYTES,
                    ))
                } else {
                    Arc::new(RecentTxCache::new(TXRR2_RECENT_TX_CACHE_CAP))
                },
            )
        } else {
            None
        };
        let initial_crawl_info = CrawlServerInfo {
            build_version: config.user_agent.clone(),
            complete_ledgers: "empty".to_owned(),
            server_domain: config.server_domain.clone(),
            server_state: "disconnected".to_owned(),
            validated_seq: None,
            validated_hash: None,
            validated_close_time: None,
            unl_sites: Vec::new(),
        };
        let inner = Arc::new(OverlayInner {
            config,
            local_addr,
            started_at: Instant::now(),
            tls,
            table,
            crawl_info: Arc::new(RwLock::new(initial_crawl_info)),
            crawl_cache: StdMutex::new(None),
            crawl_limiter: StdMutex::new(CrawlRateLimiter::new()),
            pings_sent: Arc::new(AtomicU64::new(0)),
            gossip_stats: Arc::new(GossipStats::default()),
            inbound_sem: Arc::new(Semaphore::new(max_pending_inbound)),
            inbound_bulk_write_sem,
            global_bulk_write_sem,
            pending_inbound_by_ip: Arc::new(StdMutex::new(HashMap::new())),
            event_tx,
            shutdown_tx,
            tasks: Mutex::new(Vec::new()),
            tx_dedup,
            recent_tx_cache,
            trusted_signers: Arc::new(std::sync::RwLock::new(None)),
            consensus_dedup: Arc::new(SharedConsensusDedup::default_cap()),
        });

        let accept_inner = Arc::clone(&inner);
        let accept_handle = tokio::spawn(run_accept_loop(listener, accept_inner, shutdown_rx));
        inner.tasks.lock().await.push(accept_handle);

        Ok((OverlayHandle { inner }, event_rx))
    }
}

/// Cloneable async control handle to a running [`OverlayManager`].
#[derive(Debug, Clone)]
pub struct OverlayHandle {
    inner: Arc<OverlayInner>,
}

impl OverlayHandle {
    /// Returns the bound local listening [`SocketAddr`].
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    /// Updates live server metadata served in `GET /crawl` responses on the peer port.
    pub fn update_crawl_info(&self, info: CrawlServerInfo) {
        if let Ok(mut guard) = self.inner.crawl_info.write() {
            *guard = info;
        }
    }

    /// Returns up to `max` active outbound peers eligible for `TMEndpoints` gossip:
    /// requires `Crawl: public`, non-zero port, and a public routable IP (and returns
    /// empty when the local node is configured with `peer_private`).
    #[must_use]
    pub fn gossip_eligible_peers(&self, max: usize) -> Vec<SocketAddr> {
        if self.inner.config.peer_private || max == 0 {
            return Vec::new();
        }
        let tbl = self.inner.table.read().expect("peer table lock poisoned");
        tbl.by_id
            .values()
            .filter_map(|h| {
                if h.direction() != PeerDirection::Outbound || !h.crawl_public() {
                    return None;
                }
                let snap = h.snapshot();
                (snap.state == crate::peer::PeerState::Active
                    && snap.addr.port() != 0
                    && is_public_crawl_ip(snap.addr.ip()))
                .then_some(snap.addr)
            })
            .take(max)
            .collect()
    }

    /// Returns the local node's Secp256k1 [`NodePublicKey`].
    #[must_use]
    pub fn local_public_key(&self) -> NodePublicKey {
        self.inner.config.node_public_key
    }

    /// Returns the configured [`TransportMode`] for this overlay node.
    #[must_use]
    pub fn transport_mode(&self) -> TransportMode {
        self.inner.config.transport_mode
    }

    /// Updates the optional UNL signer pubkey allowlist used by peer reader tasks to drop
    /// untrusted `TMProposeSet` and `TMValidation` frames before crypto verification.
    pub fn set_trusted_signers(&self, signers: Option<std::collections::HashSet<Vec<u8>>>) {
        if let Ok(mut guard) = self.inner.trusted_signers.write() {
            *guard = signers;
        }
    }

    /// Returns the total number of outbound `MtPing` frames (pings and pong replies) enqueued.
    #[must_use]
    pub fn pings_sent(&self) -> u64 {
        self.inner.pings_sent.load(Ordering::Relaxed)
    }

    /// Dials `addr` using the manager's configured [`TransportMode`], performs the
    /// HTTP/1.1 Upgrade handshake, registers the peer, and returns its assigned [`PeerId`].
    pub async fn connect(&self, addr: SocketAddr) -> Result<PeerId, OverlayError> {
        self.connect_with_mode(addr, self.inner.config.transport_mode)
            .await
    }

    /// Dials `addr` using an explicit [`TransportMode`] override (`Plain` or `Tls`/`Auto`),
    /// performs the HTTP/1.1 Upgrade handshake, registers the peer, and returns its [`PeerId`].
    pub async fn connect_with_mode(
        &self,
        addr: SocketAddr,
        mode: TransportMode,
    ) -> Result<PeerId, OverlayError> {
        if *self.inner.shutdown_tx.borrow() {
            return Err(OverlayError::ChannelClosed);
        }
        {
            let tbl = self.inner.table.read().expect("peer table lock poisoned");
            if tbl.by_id.len() >= self.inner.config.max_peers {
                return Err(OverlayError::MaxPeersReached(self.inner.config.max_peers));
            }
        }

        let deadline = tokio::time::Instant::now() + self.inner.config.handshake_timeout;
        let tcp_stream = tokio::time::timeout_at(deadline, TcpStream::connect(addr))
            .await
            .map_err(|_| OverlayError::Timeout("TCP connect"))??;
        if let Err(e) = tcp_stream.set_nodelay(true) {
            tracing::debug!(%addr, error = %e, "failed to enable TCP_NODELAY on outbound peer socket");
        }

        let local_tcp_addr = tcp_stream.local_addr()?;
        let peer_tcp_addr = tcp_stream.peer_addr()?;
        let mut hs_cfg = current_handshake_config(&self.inner);

        let mut tls_version = None;
        let mut peer_stream = match mode {
            TransportMode::Plain => PeerStream::Plain(tcp_stream),
            TransportMode::Tls | TransportMode::Auto => {
                let context = match &self.inner.tls {
                    Some(tls) => tls.context.clone(),
                    None => TlsMaterial::generate_ephemeral()?.context,
                };
                let (stream, session) =
                    tokio::time::timeout_at(deadline, connect_tls(&context, tcp_stream))
                        .await
                        .map_err(|_| OverlayError::Timeout("TLS handshake"))??;
                // On TLS the session cookie is always the value derived from this session's
                // Finished messages; a configured static plain-TCP cookie never applies.
                hs_cfg.shared_cookie = Some(session.cookie);
                tls_version = Some(session.version);
                stream
            }
        };

        let outcome = tokio::time::timeout_at(
            deadline,
            perform_outbound_handshake(&mut peer_stream, local_tcp_addr, peer_tcp_addr, &hs_cfg),
        )
        .await
        .map_err(|_| OverlayError::Timeout("outbound handshake"))??;
        log_verified_handshake("outbound", peer_tcp_addr, &outcome.peer, tls_version);

        register_authenticated_peer(
            &self.inner,
            peer_stream,
            tls_version,
            peer_tcp_addr,
            PeerDirection::Outbound,
            outcome.peer,
            outcome.leftover,
            None,
        )
        .await
    }

    /// Disconnects `peer_id` if currently connected.
    pub async fn disconnect(&self, peer_id: PeerId) -> Result<(), OverlayError> {
        let handle = {
            let mut tbl = self.inner.table.write().expect("peer table lock poisoned");
            let handle = tbl
                .by_id
                .remove(&peer_id)
                .ok_or(OverlayError::PeerNotFound(peer_id.0))?;
            let pk = handle.snapshot().public_key;
            if tbl.by_pubkey.get(&pk) == Some(&peer_id) {
                tbl.by_pubkey.remove(&pk);
            }
            handle
        };
        handle.close();
        Ok(())
    }

    /// Sends `msg` to a specific active `peer_id`.
    pub async fn send_to(&self, peer_id: PeerId, msg: &PeerMessage) -> Result<(), OverlayError> {
        let mut frame = BytesMut::new();
        msg.encode_frame(&mut frame)?;
        let bytes = frame.freeze();
        let priority = is_priority_outbound(msg);
        let exempt_global = is_global_budget_exempt(msg, bytes.len());

        let requires_txrr2 = matches!(
            msg,
            PeerMessage::HaveShortTxs(_) | PeerMessage::GetShortTxs(_)
        );
        let handle = {
            let tbl = self.inner.table.read().expect("peer table lock poisoned");
            let handle = tbl
                .by_id
                .get(&peer_id)
                .ok_or(OverlayError::PeerNotFound(peer_id.0))?;
            if requires_txrr2 && !handle.is_txrr2() {
                return Err(OverlayError::Framing(
                    "peer did not negotiate txrr2=1".to_owned(),
                ));
            }
            handle.clone()
        };

        handle.try_send_bytes_for(priority, exempt_global, bytes)?;
        if matches!(msg, PeerMessage::Ping(_)) {
            self.inner.pings_sent.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Returns the remaining outbound bulk byte budget (minimum of per-peer and global
    /// available byte permits, or `0` if the peer is unknown or its frame queue is full).
    pub fn remaining_bulk_write_budget(&self, peer_id: PeerId) -> usize {
        let tbl = self.inner.table.read().expect("peer table lock poisoned");
        tbl.by_id
            .get(&peer_id)
            .map_or(0, PeerHandle::remaining_bulk_write_budget)
    }

    /// Removes `tx_hash` from the wire-level transaction deduplication filter and any
    /// `txrr2=1` known-short-ID / recent-tx cache state so a subsequent relay or short-ID
    /// announcement from another peer is not suppressed (e.g., if the consumer shed the
    /// transaction from its own queue before processing it).
    pub fn unmark_tx_seen(&self, tx_hash: [u8; 32]) {
        if let Some(dedup) = &self.inner.tx_dedup {
            dedup.unmark_seen(&tx_hash);
        }
        if let Some(cache) = &self.inner.recent_tx_cache {
            unmark_tx_for_txrr2(cache, &self.inner.table, &Hash256(tx_hash));
        }
    }

    /// Broadcasts `msg` to all active peers, returning the number of peers queued.
    pub async fn broadcast(&self, msg: &PeerMessage) -> usize {
        self.broadcast_filtered(None, msg)
    }

    /// Broadcasts `msg` to all active peers except `exclude`, returning the count queued.
    pub async fn broadcast_except(&self, exclude: PeerId, msg: &PeerMessage) -> usize {
        self.broadcast_filtered(Some(exclude), msg)
    }

    fn broadcast_filtered(&self, exclude: Option<PeerId>, msg: &PeerMessage) -> usize {
        let mut known_peers = SeenPeers::default();
        if let Some(dedup) = &self.inner.tx_dedup {
            match msg {
                PeerMessage::Transaction(tx) => {
                    let tx_hash = tx.transaction_id();
                    known_peers = dedup.known_peers(&tx_hash.0);
                    dedup.mark_seen(tx_hash.0);
                    if let Some(cache) = &self.inner.recent_tx_cache {
                        record_tx_for_txrr2(cache, &self.inner.table, tx_hash, &tx.raw_transaction);
                    }
                }
                PeerMessage::Transactions(batch) => {
                    if let Some(cache) = &self.inner.recent_tx_cache {
                        let mut cached = Vec::with_capacity(batch.transactions.len());
                        for tx in &batch.transactions {
                            let tx_hash = tx.transaction_id();
                            dedup.mark_seen(tx_hash.0);
                            cached.push((tx_hash, tx.raw_transaction.as_slice()));
                        }
                        record_txs_for_txrr2(cache, &self.inner.table, &cached);
                    } else {
                        for tx in &batch.transactions {
                            let tx_hash = tx.transaction_id();
                            dedup.mark_seen(tx_hash.0);
                        }
                    }
                }
                _ => {}
            }
        }

        if let PeerMessage::Transaction(tx) = msg {
            let targets: Vec<PeerHandle> = {
                let tbl = self.inner.table.read().expect("peer table lock poisoned");
                tbl.by_id
                    .iter()
                    .filter(|(&id, _)| Some(id) != exclude && !known_peers.contains(id))
                    .map(|(_, h)| h.clone())
                    .collect()
            };
            let mut sent = 0usize;
            for handle in targets {
                if handle.try_send_tx(tx.clone()).is_ok() {
                    sent += 1;
                }
            }
            return sent;
        }

        let mut frame = BytesMut::new();
        if msg.encode_frame(&mut frame).is_err() {
            return 0;
        }
        let bytes = frame.freeze();
        let priority = is_priority_outbound(msg);
        let exempt_global = is_global_budget_exempt(msg, bytes.len());

        let requires_txrr2 = matches!(
            msg,
            PeerMessage::HaveShortTxs(_) | PeerMessage::GetShortTxs(_)
        );
        let targets: Vec<PeerHandle> = {
            let tbl = self.inner.table.read().expect("peer table lock poisoned");
            tbl.by_id
                .iter()
                .filter(|(&id, h)| {
                    Some(id) != exclude
                        && !known_peers.contains(id)
                        && (!requires_txrr2 || h.is_txrr2())
                })
                .map(|(_, h)| h.clone())
                .collect()
        };

        let mut sent = 0usize;
        for handle in targets {
            if handle
                .try_send_bytes_for(priority, exempt_global, bytes.clone())
                .is_ok()
            {
                sent += 1;
            }
        }
        if sent > 0 && matches!(msg, PeerMessage::Ping(_)) {
            self.inner
                .pings_sent
                .fetch_add(sent as u64, Ordering::Relaxed);
        }
        sent
    }

    /// Relays a [`TMTransaction`] using adaptive push-pull (`txrr2=1`) gossip:
    ///
    /// - For `txrr2=1` peers: eager-pushes the full transaction (via 5ms micro-batching)
    ///   to up to `k = 4` peers (2 lowest-RTT + 2 hash-rotated active peers, bounded by
    ///   `tx_relay_fanout` if `< 4`), and enqueues a compact salted 64-bit short ID via
    ///   `TMHaveShortTxs` to all remaining `txrr2=1` peers.
    /// - For legacy (non-`txrr2`) peers (e.g. C++ `rippled`): eager-pushes the full
    ///   transaction up to `OverlayConfig::tx_relay_fanout`, keeping legacy peers 100%
    ///   unaffected.
    ///
    /// Always excludes `exclude` and any peer already recorded in the wire dedup filter as
    /// holding this transaction. Returns the number of peers eager-pushed.
    pub async fn relay_transaction(&self, exclude: Option<PeerId>, tx: TMTransaction) -> usize {
        self.relay_transaction_with_short_ids(exclude, tx).await.0
    }

    /// Like [`Self::relay_transaction`], returning `(eager_pushed, short_id_announced)`
    /// counts so callers can distinguish whether any peer accepted either a full
    /// transaction or a compact `txrr2` short-ID announcement.
    pub async fn relay_transaction_with_short_ids(
        &self,
        exclude: Option<PeerId>,
        tx: TMTransaction,
    ) -> (usize, usize) {
        let out = self.relay_transaction_outcome(exclude, tx).await;
        (out.sent, out.announced)
    }

    /// Relays `tx` and returns full delivery outcome including whether all connected
    /// non-excluded peers were already recorded in `TxDedupFilter` as holding `tx`.
    pub async fn relay_transaction_outcome(
        &self,
        exclude: Option<PeerId>,
        tx: TMTransaction,
    ) -> TxRelayOutcome {
        let tx_hash = tx.transaction_id();
        let tx_id = tx_hash.0;
        let known_peers = if let Some(dedup) = &self.inner.tx_dedup {
            let peers = dedup.known_peers(&tx_id);
            dedup.mark_seen(tx_id);
            peers
        } else {
            SeenPeers::default()
        };
        if let Some(cache) = &self.inner.recent_tx_cache {
            record_tx_for_txrr2(cache, &self.inner.table, tx_hash, &tx.raw_transaction);
        }

        let mut connected_peers = 0usize;
        let mut txrr2_peers: Vec<(PeerId, PeerDirection, Option<Duration>, PeerHandle)> =
            Vec::new();
        let mut legacy_peers: Vec<(PeerId, PeerDirection, PeerHandle)> = Vec::new();
        {
            let tbl = self.inner.table.read().expect("peer table lock poisoned");
            for (&id, handle) in &tbl.by_id {
                if Some(id) == exclude {
                    continue;
                }
                connected_peers += 1;
                if known_peers.contains(id) {
                    continue;
                }
                if handle.is_txrr2() {
                    txrr2_peers.push((id, handle.direction(), handle.latency(), handle.clone()));
                } else {
                    legacy_peers.push((id, handle.direction(), handle.clone()));
                }
            }
        }
        let all_peers_already_have =
            connected_peers > 0 && txrr2_peers.is_empty() && legacy_peers.is_empty();

        let fanout = self.inner.config.tx_relay_fanout;
        let rot_seed = u64::from_le_bytes(tx_id[..8].try_into().unwrap_or([0; 8])) as usize;
        let mut sent = 0usize;

        // 1. Legacy non-txrr2 peers: outbound-first eager push with reserved inbound
        //    slots and fallback on WriteQueueFull up to tx_relay_fanout.
        select_legacy_relay_peers(&mut legacy_peers, fanout, rot_seed);
        let mut legacy_sent = 0usize;
        for (_, _, handle) in legacy_peers {
            if fanout > 0 && legacy_sent >= fanout {
                break;
            }
            if handle.try_send_tx(tx.clone()).is_ok() {
                legacy_sent += 1;
                sent += 1;
            }
        }

        // 2. txrr2=1 peers: outbound-first eager-push with rotating inbound reservation,
        //    WriteQueueFull fallback to compact short-ID announcement, and lazy short-ID
        //    announcements for the remainder.
        let (txrr2_sent, announced) =
            relay_tx_to_txrr2_peers(&mut txrr2_peers, tx_hash, &tx, fanout, rot_seed);
        sent += txrr2_sent;

        TxRelayOutcome {
            sent,
            announced,
            all_peers_already_have,
        }
    }

    /// Broadcasts a [`TMProposeSet`] to all active peers.
    pub async fn broadcast_proposal(&self, proposal: TMProposeSet) -> usize {
        self.broadcast(&PeerMessage::ProposeSet(proposal)).await
    }

    /// Broadcasts a [`TMValidation`] to all active peers.
    pub async fn broadcast_validation(&self, validation: TMValidation) -> usize {
        self.broadcast(&PeerMessage::Validation(validation)).await
    }

    /// Broadcasts a [`TMTransaction`] to all active peers using adaptive `txrr2=1` relay
    /// for negotiated peers and standard coalesced relay for legacy peers.
    pub async fn broadcast_transaction(&self, tx: TMTransaction) -> usize {
        self.relay_transaction(None, tx).await
    }

    /// Broadcasts a batch of locally admitted [`TMTransaction`]s to all active peers,
    /// acquiring the peer table lock once for the entire batch.
    pub async fn broadcast_transactions(&self, txs: Vec<TMTransaction>) -> usize {
        if txs.is_empty() {
            return 0;
        }
        let mut prepared: Vec<(Hash256, TMTransaction, SeenPeers)> = Vec::with_capacity(txs.len());
        for tx in txs {
            let tx_hash = tx.transaction_id();
            let known_peers = if let Some(dedup) = &self.inner.tx_dedup {
                let peers = dedup.known_peers(&tx_hash.0);
                dedup.mark_seen(tx_hash.0);
                peers
            } else {
                SeenPeers::default()
            };
            prepared.push((tx_hash, tx, known_peers));
        }
        if let Some(cache) = &self.inner.recent_tx_cache {
            let cached: Vec<(Hash256, &[u8])> = prepared
                .iter()
                .map(|(h, tx, _)| (*h, tx.raw_transaction.as_slice()))
                .collect();
            record_txs_for_txrr2(cache, &self.inner.table, &cached);
        }

        let all_peers: Vec<(PeerId, PeerDirection, bool, Option<Duration>, PeerHandle)> = {
            let tbl = self.inner.table.read().expect("peer table lock poisoned");
            tbl.by_id
                .iter()
                .map(|(&id, handle)| {
                    (
                        id,
                        handle.direction(),
                        handle.is_txrr2(),
                        handle.latency(),
                        handle.clone(),
                    )
                })
                .collect()
        };
        if all_peers.is_empty() {
            return 0;
        }

        let fanout = self.inner.config.tx_relay_fanout;
        let mut total_sent = 0usize;
        for (tx_hash, tx, known_peers) in prepared {
            let rot_seed = u64::from_le_bytes(tx_hash.0[..8].try_into().unwrap_or([0; 8])) as usize;
            let mut txrr2_peers: Vec<(PeerId, PeerDirection, Option<Duration>, &PeerHandle)> =
                Vec::new();
            let mut legacy_peers: Vec<(PeerId, PeerDirection, &PeerHandle)> = Vec::new();
            for (id, dir, is_txrr2, lat, handle) in &all_peers {
                if known_peers.contains(*id) {
                    continue;
                }
                if *is_txrr2 {
                    txrr2_peers.push((*id, *dir, *lat, handle));
                } else {
                    legacy_peers.push((*id, *dir, handle));
                }
            }
            select_legacy_relay_peers(&mut legacy_peers, fanout, rot_seed);
            let mut legacy_sent = 0usize;
            for (_, _, handle) in legacy_peers {
                if fanout > 0 && legacy_sent >= fanout {
                    break;
                }
                if handle.try_send_tx(tx.clone()).is_ok() {
                    legacy_sent += 1;
                    total_sent += 1;
                }
            }
            let (txrr2_sent, _) =
                relay_tx_to_txrr2_peers(&mut txrr2_peers, tx_hash, &tx, fanout, rot_seed);
            total_sent += txrr2_sent;
        }
        total_sent
    }

    /// Broadcasts a [`TMStatusChange`] to all active peers.
    pub async fn broadcast_status(&self, status: TMStatusChange) -> usize {
        self.broadcast(&PeerMessage::StatusChange(status)).await
    }

    /// Sends a [`TMGetLedger`] request to `peer_id`.
    pub async fn request_ledger(
        &self,
        peer_id: PeerId,
        req: TMGetLedger,
    ) -> Result<(), OverlayError> {
        self.send_to(peer_id, &PeerMessage::GetLedger(req)).await
    }

    /// Sends a [`TMLedgerData`] response to `peer_id`.
    pub async fn send_ledger_data(
        &self,
        peer_id: PeerId,
        data: TMLedgerData,
    ) -> Result<(), OverlayError> {
        self.send_to(peer_id, &PeerMessage::LedgerData(data)).await
    }

    /// Updates the local node's closed/previous ledger hashes and sequence used for
    /// subsequent handshakes and peer convergence tracking.
    pub async fn update_local_ledger(
        &self,
        closed: Option<Hash256>,
        previous: Option<Hash256>,
        seq: Option<u32>,
    ) {
        let mut tbl = self.inner.table.write().expect("peer table lock poisoned");
        tbl.local_closed_ledger = closed;
        tbl.local_previous_ledger = previous;
        tbl.local_ledger_seq = seq;
    }

    /// Returns snapshots of all currently active peers.
    pub async fn peers(&self) -> Vec<PeerInfo> {
        let tbl = self.inner.table.read().expect("peer table lock poisoned");
        tbl.by_id.values().map(PeerHandle::snapshot).collect()
    }

    /// Returns the number of currently connected peers.
    pub async fn peer_count(&self) -> usize {
        let tbl = self.inner.table.read().expect("peer table lock poisoned");
        tbl.by_id.len()
    }

    /// Returns the total number of duplicate inbound transactions dropped at the peer edge.
    #[must_use]
    pub fn tx_dedup_dropped(&self) -> u64 {
        self.inner
            .tx_dedup
            .as_ref()
            .map_or(0, |d| d.dropped_duplicates())
    }

    /// Returns a lock-free snapshot of wire-level transaction gossip efficiency counters.
    #[must_use]
    pub fn gossip_stats(&self) -> GossipStatsSnapshot {
        self.inner.gossip_stats.snapshot()
    }

    #[cfg(test)]
    pub(crate) fn announce_short_tx(&self, peer_id: PeerId, tx: &TMTransaction) -> bool {
        let tx_hash = tx.transaction_id();
        if let Some(cache) = &self.inner.recent_tx_cache {
            record_tx_for_txrr2(cache, &self.inner.table, tx_hash, &tx.raw_transaction);
        }
        let tbl = self.inner.table.read().expect("peer table lock poisoned");
        tbl.by_id
            .get(&peer_id)
            .is_some_and(|h| h.enqueue_short_tx(tx_hash))
    }

    #[cfg(test)]
    pub(crate) fn peer_txrr2_key(&self, peer_id: PeerId) -> Option<[u8; 16]> {
        let tbl = self.inner.table.read().expect("peer table lock poisoned");
        tbl.by_id.get(&peer_id).and_then(PeerHandle::txrr2_key)
    }

    /// Gracefully stops the listener and disconnects all active peers.
    pub async fn shutdown(&self) {
        let _ = self.inner.shutdown_tx.send(true);
        let handles: Vec<PeerHandle> = {
            let mut tbl = self.inner.table.write().expect("peer table lock poisoned");
            tbl.by_pubkey.clear();
            tbl.by_id.drain().map(|(_, h)| h).collect()
        };
        for handle in handles {
            handle.close();
        }
        loop {
            let batch: Vec<JoinHandle<()>> = {
                let mut tasks = self.inner.tasks.lock().await;
                tasks.drain(..).collect()
            };
            if batch.is_empty() {
                break;
            }
            for task in batch {
                let _ = task.await;
            }
        }
    }
}

fn current_handshake_config(inner: &OverlayInner) -> HandshakeConfig {
    let (closed, previous) = {
        let tbl = inner.table.read().expect("peer table lock poisoned");
        (tbl.local_closed_ledger, tbl.local_previous_ledger)
    };
    inner.config.handshake_config(closed, previous)
}

async fn run_accept_loop(
    listener: TcpListener,
    inner: Arc<OverlayInner>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer_addr)) => {
                        if *shutdown_rx.borrow() || *inner.shutdown_tx.borrow() {
                            drop(stream);
                            break;
                        }
                        let Some(ip_guard) = try_acquire_pending_ip(&inner, peer_addr.ip()) else {
                            tracing::debug!(
                                %peer_addr,
                                "dropping inbound connection before handshake: per-IP pending cap reached"
                            );
                            drop(stream);
                            continue;
                        };
                        let Ok(permit) = Arc::clone(&inner.inbound_sem).try_acquire_owned() else {
                            drop(ip_guard);
                            drop(stream);
                            continue;
                        };
                        let inner_conn = Arc::clone(&inner);
                        let handle = tokio::spawn(async move {
                            handle_inbound_owned(inner_conn, stream, peer_addr, permit, ip_guard)
                                .await;
                        });
                        // Prune completed join handles periodically so task list stays bounded.
                        let mut tasks = inner.tasks.lock().await;
                        if *shutdown_rx.borrow() || *inner.shutdown_tx.borrow() {
                            handle.abort();
                            drop(tasks);
                            let _ = handle.await;
                            break;
                        }
                        tasks.retain(|t| !t.is_finished());
                        tasks.push(handle);
                    }
                    Err(e) => {
                        tracing::warn!("overlay listener accept error: {e}");
                        tokio::select! {
                            biased;
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                        }
                        continue;
                    }
                }
            }
        }
    }
}

/// Normalizes an inbound peer IP for per-IP rate limiting and connection caps:
/// - Unwraps IPv4-mapped IPv6 addresses via `to_canonical()`.
/// - Leaves loopback addresses untouched (local testing/co-located services).
/// - Groups non-loopback IPv6 addresses into `/48` subnet buckets so a single IPv6 allocation
///   cannot bypass `max_inbound_per_ip` or `pending_inbound_by_ip` by rotating `/128` suffixes.
fn normalize_inbound_ip_bucket(ip: IpAddr) -> IpAddr {
    let canonical = ip.to_canonical();
    if canonical.is_loopback() {
        return canonical;
    }
    match canonical {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0))
        }
    }
}

struct AcceptingReservation {
    table: Arc<RwLock<PeerTable>>,
    ip_bucket: Option<IpAddr>,
    active: bool,
}

impl AcceptingReservation {
    fn try_acquire(
        table: &Arc<RwLock<PeerTable>>,
        max_peers: usize,
        max_inbound: usize,
        peer_ip: std::net::IpAddr,
        max_inbound_per_ip: usize,
    ) -> Option<Self> {
        let mut tbl = table.write().expect("peer table lock poisoned");
        let inbound_count = tbl
            .by_id
            .values()
            .filter(|h| h.snapshot().direction == PeerDirection::Inbound)
            .count();
        if tbl.by_id.len() + tbl.accepting_inbound >= max_peers
            || inbound_count + tbl.accepting_inbound >= max_inbound
        {
            return None;
        }
        let bucket = normalize_inbound_ip_bucket(peer_ip);
        let tracked_bucket = if !bucket.is_loopback() && max_inbound_per_ip > 0 {
            let connected_same_bucket = tbl
                .by_id
                .values()
                .filter(|h| {
                    let snap = h.snapshot();
                    snap.direction == PeerDirection::Inbound
                        && normalize_inbound_ip_bucket(snap.addr.ip()) == bucket
                })
                .count();
            let pending_same_bucket = tbl
                .accepting_inbound_by_ip
                .get(&bucket)
                .copied()
                .unwrap_or(0);
            if connected_same_bucket + pending_same_bucket >= max_inbound_per_ip {
                return None;
            }
            *tbl.accepting_inbound_by_ip.entry(bucket).or_insert(0) += 1;
            Some(bucket)
        } else {
            None
        };
        tbl.accepting_inbound += 1;
        Some(Self {
            table: Arc::clone(table),
            ip_bucket: tracked_bucket,
            active: true,
        })
    }

    fn release_from_locked(&mut self, tbl: &mut PeerTable) {
        if self.active {
            tbl.accepting_inbound = tbl.accepting_inbound.saturating_sub(1);
            if let Some(bucket) = self.ip_bucket.take() {
                if let Some(count) = tbl.accepting_inbound_by_ip.get_mut(&bucket) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        tbl.accepting_inbound_by_ip.remove(&bucket);
                    }
                }
            }
            self.active = false;
        }
    }
}

impl Drop for AcceptingReservation {
    fn drop(&mut self) {
        if self.active {
            let table = Arc::clone(&self.table);
            if let Ok(mut tbl) = table.write() {
                self.release_from_locked(&mut tbl);
            } else {
                self.active = false;
            };
        }
    }
}

fn effective_max_pending_per_ip(config: &OverlayConfig) -> usize {
    let max_pending_inbound = config.max_peers.clamp(8, 64);
    if config.max_inbound_per_ip > 0 {
        config
            .max_inbound_per_ip
            .min((max_pending_inbound / 2).max(1))
    } else {
        (max_pending_inbound / 4).clamp(2, 8)
    }
}

struct PendingIpGuard {
    inner: Option<(PendingIpCounts, IpAddr)>,
}

impl Drop for PendingIpGuard {
    fn drop(&mut self) {
        if let Some((pending, canonical_ip)) = self.inner.take() {
            let mut map = pending.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(count) = map.get_mut(&canonical_ip) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    map.remove(&canonical_ip);
                }
            }
        }
    }
}

fn try_acquire_pending_ip(inner: &OverlayInner, peer_ip: IpAddr) -> Option<PendingIpGuard> {
    let bucket = normalize_inbound_ip_bucket(peer_ip);
    if bucket.is_loopback() {
        return Some(PendingIpGuard { inner: None });
    }
    let cap = effective_max_pending_per_ip(&inner.config);
    let mut map = inner
        .pending_inbound_by_ip
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let current = map.get(&bucket).copied().unwrap_or(0);
    if current >= cap {
        return None;
    }
    map.insert(bucket, current + 1);
    Some(PendingIpGuard {
        inner: Some((Arc::clone(&inner.pending_inbound_by_ip), bucket)),
    })
}

fn redirect_addrs(table: &Arc<RwLock<PeerTable>>, peer_private: bool) -> Vec<SocketAddr> {
    if peer_private {
        return Vec::new();
    }
    let tbl = table.read().expect("peer table lock poisoned");
    tbl.by_id
        .values()
        .filter_map(|h| {
            if h.direction() != PeerDirection::Outbound || !h.crawl_public() {
                return None;
            }
            let snap = h.snapshot();
            is_public_crawl_ip(snap.addr.ip()).then_some(snap.addr)
        })
        .take(8)
        .collect()
}

async fn handle_inbound_owned(
    inner: Arc<OverlayInner>,
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    _permit: OwnedSemaphorePermit,
    _ip_guard: PendingIpGuard,
) {
    if *inner.shutdown_tx.borrow() {
        return;
    }
    if let Err(e) = stream.set_nodelay(true) {
        tracing::debug!(%peer_addr, error = %e, "failed to enable TCP_NODELAY on inbound peer socket");
    }
    let mut shutdown_rx = inner.shutdown_tx.subscribe();
    if *shutdown_rx.borrow() {
        return;
    }

    let max_inbound = inner.config.effective_max_inbound_peers();
    let (slot_full, ip_full) = {
        let tbl = inner.table.read().expect("peer table lock poisoned");
        let inbound_count = tbl
            .by_id
            .values()
            .filter(|h| h.snapshot().direction == PeerDirection::Inbound)
            .count();
        let ip_full = {
            let bucket = normalize_inbound_ip_bucket(peer_addr.ip());
            !bucket.is_loopback()
                && inner.config.max_inbound_per_ip > 0
                && tbl
                    .by_id
                    .values()
                    .filter(|h| {
                        let snap = h.snapshot();
                        snap.direction == PeerDirection::Inbound
                            && normalize_inbound_ip_bucket(snap.addr.ip()) == bucket
                    })
                    .count()
                    + tbl
                        .accepting_inbound_by_ip
                        .get(&bucket)
                        .copied()
                        .unwrap_or(0)
                    >= inner.config.max_inbound_per_ip
        };
        (
            tbl.by_id.len() >= inner.config.max_peers || inbound_count >= max_inbound,
            ip_full,
        )
    };
    // Drop per-IP-capped connections immediately at TCP accept without performing an
    // asymmetric TLS handshake or burning an inbound_sem permit on 503 redirects.
    if ip_full {
        return;
    }
    // Shielded private nodes refusing all inbound peers drop at TCP accept without
    // burning asymmetric TLS handshake CPU or fingerprinting the peer port with 503.
    if inner.config.peer_private && max_inbound == 0 {
        return;
    }
    if slot_full {
        let addrs = redirect_addrs(&inner.table, inner.config.peer_private);
        let reject_timeout = inner.config.handshake_timeout.min(Duration::from_secs(5));
        let crawl_peek_timeout = Duration::from_secs(2).min(reject_timeout);
        let crawl_allowed = !inner.config.peer_private && inner.config.crawl_enabled;
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {}
            _ = tokio::time::timeout(reject_timeout, async {
                let use_tls = match inner.config.transport_mode {
                    TransportMode::Plain => false,
                    TransportMode::Tls => true,
                    TransportMode::Auto => {
                        let mut peek_buf = [0u8; 2];
                        match stream.peek(&mut peek_buf).await {
                            Ok(n) => looks_like_tls_client_hello(&peek_buf[..n]),
                            Err(_) => false,
                        }
                    }
                };
                if use_tls {
                    if let Some(tls) = &inner.tls {
                        if let Ok((mut tls_stream, _)) = accept_tls(&tls.context, stream).await {
                            if crawl_allowed
                                && tokio::time::timeout(
                                    crawl_peek_timeout,
                                    peek_is_crawl_request(&mut tls_stream, DEFAULT_MAX_HEADER_BYTES),
                                )
                                .await
                                .ok()
                                .and_then(Result::ok)
                                .unwrap_or(false)
                            {
                                serve_crawl_request(&inner, &mut tls_stream, peer_addr).await;
                            } else {
                                let _ = write_service_unavailable(&mut tls_stream, &addrs).await;
                                let _ = tls_stream.shutdown().await;
                            }
                        }
                    }
                } else if crawl_allowed
                    && tokio::time::timeout(
                        crawl_peek_timeout,
                        peek_is_crawl_request(&mut stream, DEFAULT_MAX_HEADER_BYTES),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or(false)
                {
                    serve_crawl_request(&inner, &mut stream, peer_addr).await;
                } else {
                    let _ = write_service_unavailable(&mut stream, &addrs).await;
                }
            }) => {}
        }
        return;
    }

    let Ok(local_addr) = stream.local_addr() else {
        return;
    };
    let mut hs_cfg = current_handshake_config(&inner);
    let (mut peer_stream, tls_version, inbound_req) = tokio::select! {
        biased;
        changed = shutdown_rx.changed() => {
            if changed.is_err() || *shutdown_rx.borrow() {
                return;
            }
            return;
        }
        res = tokio::time::timeout(inner.config.handshake_timeout, async {
            let use_tls = match inner.config.transport_mode {
                TransportMode::Plain => false,
                TransportMode::Tls => true,
                TransportMode::Auto => {
                    let mut peek_buf = [0u8; 2];
                    let n = stream.peek(&mut peek_buf).await?;
                    looks_like_tls_client_hello(&peek_buf[..n])
                }
            };
            let mut tls_version = None;
            let mut peer_stream = if use_tls {
                let tls = inner.tls.as_ref().ok_or_else(|| {
                    OverlayError::Tls("TLS material missing for inbound connection".to_owned())
                })?;
                let (tls_stream, session) = accept_tls(&tls.context, stream).await?;
                // On TLS the session cookie is always the value derived from this session's
                // Finished messages; a configured static plain-TCP cookie never applies.
                hs_cfg.shared_cookie = Some(session.cookie);
                tls_version = Some(session.version);
                tls_stream
            } else {
                PeerStream::Plain(stream)
            };
            let inbound_req =
                read_inbound_request(&mut peer_stream, local_addr, peer_addr, &hs_cfg).await?;
            Ok::<_, OverlayError>((peer_stream, tls_version, inbound_req))
        }) => {
            match res {
                Ok(Ok(triple)) => triple,
                Ok(Err(e)) => {
                    tracing::debug!("inbound handshake failed from {peer_addr}: {e}");
                    return;
                }
                Err(_) => {
                    tracing::debug!("inbound handshake timed out from {peer_addr}");
                    return;
                }
            }
        }
    };

    let (negotiated, outcome) = match inbound_req {
        InboundRequest::Crawl => {
            let crawl_timeout = inner.config.handshake_timeout.min(Duration::from_secs(5));
            let _ = tokio::time::timeout(
                crawl_timeout,
                serve_crawl_request(&inner, &mut peer_stream, peer_addr),
            )
            .await;
            return;
        }
        InboundRequest::Upgrade {
            negotiated,
            outcome,
        } => (negotiated, *outcome),
    };

    let Some(reservation) = AcceptingReservation::try_acquire(
        &inner.table,
        inner.config.max_peers,
        max_inbound,
        peer_addr.ip(),
        inner.config.max_inbound_per_ip,
    ) else {
        let addrs = redirect_addrs(&inner.table, inner.config.peer_private);
        let reject_timeout = inner.config.handshake_timeout.min(Duration::from_secs(5));
        let _ = tokio::time::timeout(reject_timeout, async {
            let _ = write_service_unavailable(&mut peer_stream, &addrs).await;
            let _ = peer_stream.shutdown().await;
        })
        .await;
        return;
    };

    if let Err(e) = tokio::time::timeout(
        inner.config.handshake_timeout,
        write_inbound_upgrade_response(
            &mut peer_stream,
            &hs_cfg,
            negotiated,
            &outcome.peer.shared_cookie,
        ),
    )
    .await
    .unwrap_or(Err(OverlayError::Timeout("inbound upgrade response")))
    {
        tracing::debug!("inbound 101 write failed for {peer_addr}: {e}");
        return;
    }

    log_verified_handshake("inbound", peer_addr, &outcome.peer, tls_version);

    if let Err(e) = register_authenticated_peer(
        &inner,
        peer_stream,
        tls_version,
        peer_addr,
        PeerDirection::Inbound,
        outcome.peer,
        outcome.leftover,
        Some(reservation),
    )
    .await
    {
        tracing::debug!("failed to register inbound peer {peer_addr}: {e}");
    }
}

/// Records that a peer's `Session-Signature` verified against its `Public-Key` and the
/// session cookie (the Finished-message value on TLS).
fn log_verified_handshake(
    direction: &str,
    addr: SocketAddr,
    peer: &crate::handshake::PeerHandshakeInfo,
    tls_version: Option<&'static str>,
) {
    tracing::debug!(
        direction,
        %addr,
        public_key = %peer.public_key,
        protocol = %peer.protocol_version,
        tls = tls_version.unwrap_or("none"),
        cookie = if tls_version.is_some() { "tls-finished" } else { "plain-tcp" },
        user_agent = peer.user_agent.as_deref().unwrap_or(""),
        "peer handshake accepted: Session-Signature verified against Public-Key and session cookie"
    );
}

#[allow(clippy::too_many_arguments)]
async fn register_authenticated_peer(
    inner: &Arc<OverlayInner>,
    stream: PeerStream,
    tls_version: Option<&'static str>,
    addr: SocketAddr,
    direction: PeerDirection,
    handshake: crate::handshake::PeerHandshakeInfo,
    leftover: BytesMut,
    mut inbound_reservation: Option<AcceptingReservation>,
) -> Result<PeerId, OverlayError> {
    if handshake.public_key == inner.config.node_public_key {
        return Err(OverlayError::SelfConnection);
    }
    if *inner.shutdown_tx.borrow() {
        return Err(OverlayError::ChannelClosed);
    }

    let (peer_id, handle, initial_info, ready_tx, session_join) = {
        let mut tbl = inner.table.write().expect("peer table lock poisoned");
        if *inner.shutdown_tx.borrow() {
            return Err(OverlayError::ChannelClosed);
        }
        if let Some(mut res) = inbound_reservation.take() {
            res.release_from_locked(&mut tbl);
        }

        if direction == PeerDirection::Inbound && inner.config.max_inbound_per_ip > 0 {
            let bucket = normalize_inbound_ip_bucket(addr.ip());
            if !bucket.is_loopback() {
                let connected_same_bucket = tbl
                    .by_id
                    .values()
                    .filter(|h| {
                        let snap = h.snapshot();
                        snap.direction == PeerDirection::Inbound
                            && normalize_inbound_ip_bucket(snap.addr.ip()) == bucket
                    })
                    .count();
                if connected_same_bucket >= inner.config.max_inbound_per_ip {
                    return Err(OverlayError::MaxPeersReached(
                        inner.config.max_inbound_per_ip,
                    ));
                }
            }
        }

        let is_tls = stream.is_tls();
        let mut replaced_handle: Option<PeerHandle> = None;
        if let Some(&existing_id) = tbl.by_pubkey.get(&handshake.public_key) {
            let existing_snap = tbl.by_id.get(&existing_id).map(|h| h.snapshot());
            let existing_dir = existing_snap.as_ref().map(|s| s.direction);
            let existing_is_tls = existing_snap.as_ref().is_some_and(|s| s.tls);
            let outbound_wins =
                inner.config.node_public_key.as_bytes() > handshake.public_key.as_bytes();
            // Never allow an unencrypted plaintext session to evict an existing TLS session,
            // or replace any existing session outside explicit Plain test mode.
            let allow_plain_tiebreak =
                !existing_is_tls && inner.config.transport_mode == TransportMode::Plain;
            let should_replace = (is_tls || allow_plain_tiebreak)
                && match (existing_dir, direction) {
                    (Some(PeerDirection::Inbound), PeerDirection::Outbound) => outbound_wins,
                    (Some(PeerDirection::Outbound), PeerDirection::Inbound) => !outbound_wins,
                    _ => false,
                };
            if !should_replace {
                return Err(OverlayError::DuplicatePeer(handshake.public_key));
            }
            replaced_handle = tbl.by_id.remove(&existing_id);
            tbl.by_pubkey.remove(&handshake.public_key);
        } else if tbl.by_id.len() >= inner.config.max_peers {
            return Err(OverlayError::MaxPeersReached(inner.config.max_peers));
        }

        if let Some(old) = replaced_handle {
            old.close();
        }

        let peer_id = PeerId(tbl.next_id);
        tbl.next_id += 1;

        let (handle, initial_info, ready_tx, session_join) =
            create_and_spawn_peer(PeerSessionArgs {
                peer_id,
                addr,
                direction,
                tls: is_tls,
                tls_version,
                handshake,
                leftover,
                stream,
                ping_interval: inner.config.ping_interval,
                ping_timeout: inner.config.ping_timeout,
                write_queue_capacity: inner.config.write_queue_capacity,
                write_queue_max_bytes: inner.config.write_queue_max_bytes,
                subsecond_bulk_isolation: inner.config.subsecond_bulk_isolation,
                inbound_bulk_write_sem: (direction == PeerDirection::Inbound)
                    .then(|| Arc::clone(&inner.inbound_bulk_write_sem)),
                global_bulk_write_sem: Arc::clone(&inner.global_bulk_write_sem),
                tx_batch_linger: inner.config.tx_batch_linger,
                max_tx_admit_per_sec: inner.config.max_tx_admit_per_sec,
                event_tx: inner.event_tx.clone(),
                table: Arc::clone(&inner.table),
                pings_sent: Arc::clone(&inner.pings_sent),
                gossip_stats: Arc::clone(&inner.gossip_stats),
                manager_shutdown_rx: inner.shutdown_tx.subscribe(),
                verify_consensus_signatures: inner.config.verify_consensus_signatures,
                drop_inbound_transactions: inner.config.drop_inbound_transactions,
                drop_inbound_proposals: inner.config.drop_inbound_proposals,
                tx_dedup: inner.tx_dedup.clone(),
                recent_tx_cache: inner.recent_tx_cache.clone(),
                trusted_signers: Arc::clone(&inner.trusted_signers),
                consensus_dedup: Arc::clone(&inner.consensus_dedup),
            });

        tbl.by_pubkey.insert(initial_info.public_key, peer_id);
        tbl.by_id.insert(peer_id, handle.clone());
        (peer_id, handle, initial_info, ready_tx, session_join)
    };

    struct PeerRegistrationGuard {
        peer_id: PeerId,
        public_key: NodePublicKey,
        handle: PeerHandle,
        table: Arc<RwLock<PeerTable>>,
        event_tx: OverlayEventSender,
        armed: bool,
    }

    impl Drop for PeerRegistrationGuard {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            self.handle.close();
            if let Ok(mut tbl) = self.table.write() {
                tbl.by_id.remove(&self.peer_id);
                if tbl.by_pubkey.get(&self.public_key) == Some(&self.peer_id) {
                    tbl.by_pubkey.remove(&self.public_key);
                }
            }
            self.event_tx.remove_peer_budget(self.peer_id);
        }
    }

    let mut reg_guard = PeerRegistrationGuard {
        peer_id,
        public_key: initial_info.public_key,
        handle: handle.clone(),
        table: Arc::clone(&inner.table),
        event_tx: inner.event_tx.clone(),
        armed: true,
    };

    if inner.event_tx.is_closed() || *inner.shutdown_tx.borrow() {
        drop(reg_guard);
        drop(ready_tx);
        let _ = session_join.await;
        return Err(OverlayError::ChannelClosed);
    }

    let mut tasks = inner.tasks.lock().await;
    if *inner.shutdown_tx.borrow() {
        drop(tasks);
        drop(reg_guard);
        drop(ready_tx);
        let _ = session_join.await;
        return Err(OverlayError::ChannelClosed);
    }
    tasks.retain(|t| !t.is_finished());
    tasks.push(session_join);
    drop(tasks);

    // Disarm the cancellation guard right before releasing the peer session task;
    // from this point `run_peer_session` owns table cleanup on exit.
    reg_guard.armed = false;

    // Release the peer session task; it emits OverlayEvent::PeerConnected first
    // before reading or emitting any peer messages, preventing self-deadlock on a
    // saturated priority_tx when the event loop calls OverlayHandle::connect().
    let _ = ready_tx.send(());

    Ok(peer_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{PingType, TMPing};
    use crate::peer::OverlayEvent;
    use xrpl_crypto::Seed;

    #[tokio::test]
    async fn send_to_is_non_blocking_when_write_queue_full() {
        let (pk_a, sk_a) = Seed::from_passphrase("send-nb-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_b, sk_b) = Seed::from_passphrase("send-nb-b")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.write_queue_capacity = 8;
        let (node_a, _rx_a) = OverlayManager::start(cfg_a).await.unwrap();

        // Bind a raw listener and complete handshake without reading further frames so
        // node_a's outbound write queue saturates against the TCP send buffer.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let (mut s, remote) = listener.accept().await.unwrap();
            let local = s.local_addr().unwrap();
            let hs = HandshakeConfig::new(pk_b, sk_b);
            let _ = crate::handshake::perform_inbound_handshake(&mut s, local, remote, &hs)
                .await
                .unwrap();
            // Hold socket open without reading until dropped.
            tokio::time::sleep(Duration::from_secs(5)).await;
            s
        });

        let peer_id = node_a.connect(peer_addr).await.unwrap();
        let payload = PeerMessage::Unknown {
            message_type: crate::framing::MessageType::MtLedgerData.as_u16(),
            payload: vec![0xABu8; 64 * 1024],
        };

        let mut saw_full = false;
        let res = tokio::time::timeout(Duration::from_secs(2), async {
            for _ in 0..512 {
                match node_a.send_to(peer_id, &payload).await {
                    Ok(()) => {}
                    Err(OverlayError::WriteQueueFull) => {
                        saw_full = true;
                        break;
                    }
                    Err(e) => panic!("unexpected send_to error: {e}"),
                }
            }
            // Bulk saturation must NOT reject high-priority consensus/control frames:
            // the priority lane remains available independently until its own capacity fills.
            let ping = PeerMessage::Ping(TMPing {
                ping_type: PingType::PtPing,
                seq: Some(1),
                ping_time: None,
                net_time: None,
            });
            assert!(
                node_a.send_to(peer_id, &ping).await.is_ok(),
                "priority lane should accept ping even when bulk lane is full"
            );
            // Filling the priority lane itself must also return WriteQueueFull non-blockingly.
            let mut saw_prio_full = false;
            for seq in 2..=512u32 {
                let p = PeerMessage::Ping(TMPing {
                    ping_type: PingType::PtPing,
                    seq: Some(seq),
                    ping_time: None,
                    net_time: None,
                });
                match node_a.send_to(peer_id, &p).await {
                    Ok(()) => {}
                    Err(OverlayError::WriteQueueFull) => {
                        saw_prio_full = true;
                        break;
                    }
                    Err(e) => panic!("unexpected priority send_to error: {e}"),
                }
            }
            assert!(
                saw_prio_full,
                "expected priority lane WriteQueueFull when saturated"
            );
        })
        .await;
        assert!(
            res.is_ok(),
            "send_to blocked instead of returning WriteQueueFull"
        );
        assert!(
            saw_full,
            "expected WriteQueueFull once write queue saturated"
        );

        srv_task.abort();
        node_a.shutdown().await;
    }

    #[tokio::test]
    async fn bulk_write_queue_enforces_byte_budget_and_releases_on_disconnect() {
        let (pk_a, sk_a) = Seed::from_passphrase("bulk-budget-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_b, sk_b) = Seed::from_passphrase("bulk-budget-b")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let byte_budget = 8 * 1024 * 1024;
        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.write_queue_capacity = 256;
        cfg_a.write_queue_max_bytes = byte_budget;
        cfg_a.global_write_queue_max_bytes = byte_budget;
        let (node_a, _rx_a) = OverlayManager::start(cfg_a).await.unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let (drop_srv_tx, drop_srv_rx) = tokio::sync::oneshot::channel::<()>();
        let srv_task = tokio::spawn(async move {
            let (mut s, remote) = listener.accept().await.unwrap();
            let local = s.local_addr().unwrap();
            let hs = HandshakeConfig::new(pk_b, sk_b);
            let _ = crate::handshake::perform_inbound_handshake(&mut s, local, remote, &hs)
                .await
                .unwrap();
            let _ = drop_srv_rx.await;
            drop(s);
        });

        let peer_id = node_a.connect(peer_addr).await.unwrap();
        let frame_4mib = PeerMessage::LedgerData(crate::messages::TMLedgerData {
            ledger_hash: Hash256([0x11; 32]),
            ledger_seq: 1,
            info_type: crate::messages::TMLedgerInfoType::LiAsNode,
            nodes: vec![crate::messages::TMLedgerNode {
                nodedata: vec![0xCDu8; 4 * 1024 * 1024],
                nodeid: Some(vec![0u8; 33]),
                id: None,
                depth: None,
            }],
            request_cookie: None,
            error: None,
        });

        let mut sent_ok = 0usize;
        let mut saw_full = false;
        for _ in 0..32 {
            match node_a.send_to(peer_id, &frame_4mib).await {
                Ok(()) => sent_ok += 1,
                Err(OverlayError::WriteQueueFull) => {
                    saw_full = true;
                    break;
                }
                Err(e) => panic!("unexpected send_to error: {e}"),
            }
        }
        assert!(
            saw_full,
            "expected WriteQueueFull once byte budget exhausted"
        );
        assert!(
            sent_ok < 16,
            "expected WriteQueueFull well before 256-frame slot limit, sent {sent_ok} 4 MiB frames"
        );
        assert!(
            node_a.remaining_bulk_write_budget(peer_id) < 4 * 1024 * 1024,
            "remaining bulk write budget should be below one 4 MiB frame"
        );

        // Disconnect peer and verify global byte-budget permits are fully released.
        let _ = drop_srv_tx.send(());
        let _ = node_a.disconnect(peer_id).await;
        let _ = srv_task.await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while node_a.inner.global_bulk_write_sem.available_permits() < byte_budget
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            node_a.inner.global_bulk_write_sem.available_permits(),
            byte_budget,
            "all global bulk write byte permits must be released after peer disconnect"
        );
        node_a.shutdown().await;
    }

    #[tokio::test]
    async fn overlay_manager_dedups_duplicate_transactions_across_two_peers() {
        use crate::messages::TransactionStatus;

        let (pk_hub, sk_hub) = Seed::from_passphrase("dedup-tcp-hub")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_p1, sk_p1) = Seed::from_passphrase("dedup-tcp-p1")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_p2, sk_p2) = Seed::from_passphrase("dedup-tcp-p2")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let (hub, mut hub_rx) = OverlayManager::start(OverlayConfig::new(
            pk_hub,
            sk_hub,
            "127.0.0.1:0".parse().unwrap(),
        ))
        .await
        .unwrap();
        let (p1, _p1_rx) = OverlayManager::start(OverlayConfig::new(
            pk_p1,
            sk_p1,
            "127.0.0.1:0".parse().unwrap(),
        ))
        .await
        .unwrap();
        let (p2, _p2_rx) = OverlayManager::start(OverlayConfig::new(
            pk_p2,
            sk_p2,
            "127.0.0.1:0".parse().unwrap(),
        ))
        .await
        .unwrap();

        let p1_to_hub = p1.connect(hub.local_addr()).await.unwrap();
        let p2_to_hub = p2.connect(hub.local_addr()).await.unwrap();

        // Wait until hub observes both PeerConnected events.
        let mut connected = 0;
        while connected < 2 {
            if let OverlayEvent::PeerConnected(_) =
                tokio::time::timeout(Duration::from_secs(2), hub_rx.recv())
                    .await
                    .expect("timed out waiting for PeerConnected")
                    .expect("event stream closed")
            {
                connected += 1;
            }
        }

        let shared_tx = TMTransaction {
            raw_transaction: vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01],
            status: TransactionStatus::TsNew,
            receive_timestamp: Some(100),
            deferred: None,
        };
        let unique_p1 = TMTransaction {
            raw_transaction: vec![0xAA, 0x01, 0x02, 0x03],
            status: TransactionStatus::TsNew,
            receive_timestamp: Some(101),
            deferred: None,
        };
        let unique_p2 = TMTransaction {
            raw_transaction: vec![0xBB, 0x04, 0x05, 0x06],
            status: TransactionStatus::TsNew,
            receive_timestamp: Some(102),
            deferred: None,
        };

        // Both peers send the exact same shared_tx plus their own unique tx.
        p1.send_to(p1_to_hub, &PeerMessage::Transaction(shared_tx.clone()))
            .await
            .unwrap();
        p2.send_to(p2_to_hub, &PeerMessage::Transaction(shared_tx.clone()))
            .await
            .unwrap();
        p1.send_to(p1_to_hub, &PeerMessage::Transaction(unique_p1.clone()))
            .await
            .unwrap();
        p2.send_to(p2_to_hub, &PeerMessage::Transaction(unique_p2.clone()))
            .await
            .unwrap();

        let mut received = Vec::new();
        while received.len() < 3 {
            let ev = tokio::time::timeout(Duration::from_secs(2), hub_rx.recv())
                .await
                .expect("timed out waiting for unique transactions")
                .expect("event stream closed");
            if let OverlayEvent::Message {
                message: PeerMessage::Transaction(tx),
                ..
            } = ev
            {
                received.push(tx.raw_transaction);
            }
        }

        // Wait briefly to ensure no 4th (duplicate) transaction arrives.
        let extra = tokio::time::timeout(Duration::from_millis(100), hub_rx.recv()).await;
        assert!(
            extra.is_err(),
            "duplicate TMTransaction should have been dropped at peer edge, got {extra:?}"
        );
        assert_eq!(hub.tx_dedup_dropped(), 1);
        assert!(received.contains(&shared_tx.raw_transaction));
        assert!(received.contains(&unique_p1.raw_transaction));
        assert!(received.contains(&unique_p2.raw_transaction));

        p1.shutdown().await;
        p2.shutdown().await;
        hub.shutdown().await;
    }

    #[tokio::test]
    async fn pings_sent_counts_keepalive_pings_and_pongs() {
        let (pk_a, sk_a) = Seed::from_passphrase("pings-sent-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_b, sk_b) = Seed::from_passphrase("pings-sent-b")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.ping_interval = Duration::from_millis(30);
        cfg_a.ping_timeout = Duration::from_secs(5);
        let mut cfg_b = OverlayConfig::new(pk_b, sk_b, "127.0.0.1:0".parse().unwrap());
        cfg_b.ping_interval = Duration::from_secs(60);

        let (node_a, mut rx_a) = OverlayManager::start(cfg_a).await.unwrap();
        let (node_b, rx_b) = OverlayManager::start(cfg_b).await.unwrap();
        assert_eq!(node_a.pings_sent(), 0);
        assert_eq!(node_b.pings_sent(), 0);

        let _ = node_a.connect(node_b.local_addr()).await.unwrap();

        // Wait for node_a to receive a PtPong reply to its keepalive PtPing.
        tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(ev) = rx_a.recv().await {
                if let OverlayEvent::Message {
                    message: PeerMessage::Ping(p),
                    ..
                } = ev
                {
                    if p.ping_type == PingType::PtPong {
                        break;
                    }
                }
            }
        })
        .await
        .expect("timed out waiting for PtPong");

        assert!(node_a.pings_sent() >= 1);
        assert!(node_b.pings_sent() >= 1);
        drop(rx_b);
        node_a.shutdown().await;
        node_b.shutdown().await;
    }

    #[tokio::test]
    async fn relay_transaction_suppresses_known_peers_and_caps_fanout() {
        let (hub_pk, hub_sk) = Seed::from_passphrase("relay-cap-hub")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut hub_cfg = OverlayConfig::new(hub_pk, hub_sk, "127.0.0.1:0".parse().unwrap());
        hub_cfg.tx_relay_fanout = 2;
        let (hub, mut hub_rx) = OverlayManager::start(hub_cfg).await.unwrap();
        let hub_addr = hub.local_addr();

        // Connect 5 peers to the hub.
        let mut peers = Vec::new();
        let mut peer_rxs = Vec::new();
        let mut peer_to_hub_ids = Vec::new();
        for i in 0..5 {
            let (pk, sk) = Seed::from_passphrase(&format!("relay-cap-peer-{i}"))
                .derive_node_keypair(KeyType::Secp256k1)
                .unwrap();
            let (h, rx) =
                OverlayManager::start(OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap()))
                    .await
                    .unwrap();
            let pid = h.connect(hub_addr).await.unwrap();
            peers.push(h);
            peer_rxs.push(rx);
            peer_to_hub_ids.push(pid);
        }

        // Wait until the hub registers all 5 PeerConnected events.
        let mut connected = 0usize;
        while connected < 5 {
            let ev = tokio::time::timeout(Duration::from_secs(2), hub_rx.recv())
                .await
                .expect("timed out waiting for peer connections")
                .expect("event stream closed");
            if matches!(ev, OverlayEvent::PeerConnected(_)) {
                connected += 1;
            }
        }

        let shared_tx = TMTransaction {
            raw_transaction: vec![0xCA, 0xFE, 0xBA, 0xBE, 0x42],
            status: crate::messages::TransactionStatus::TsNew,
            receive_timestamp: Some(200),
            deferred: None,
        };

        // Both peer 0 and peer 1 send `shared_tx` to the hub.
        peers[0]
            .send_to(
                peer_to_hub_ids[0],
                &PeerMessage::Transaction(shared_tx.clone()),
            )
            .await
            .unwrap();
        // Wait for the hub to receive the first copy so peer 0 is definitely first.
        let first_peer = loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), hub_rx.recv())
                .await
                .expect("timed out waiting for first tx")
                .expect("event stream closed");
            if let OverlayEvent::Message {
                peer_id,
                message: PeerMessage::Transaction(_),
                ..
            } = ev
            {
                break peer_id;
            }
        };
        peers[1]
            .send_to(
                peer_to_hub_ids[1],
                &PeerMessage::Transaction(shared_tx.clone()),
            )
            .await
            .unwrap();
        // Wait until peer 1's duplicate is recorded and dropped at the hub's peer edge.
        tokio::time::timeout(Duration::from_secs(2), async {
            while hub.tx_dedup_dropped() < 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("timed out waiting for duplicate tx drop");

        // Relay from hub: must exclude peer 0 (origin) AND peer 1 (known duplicate sender),
        // and cap fan-out at tx_relay_fanout = 2 out of the 3 remaining peers (2, 3, 4).
        let sent = hub
            .relay_transaction(Some(first_peer), shared_tx.clone())
            .await;
        assert_eq!(
            sent, 2,
            "relay_transaction must cap fan-out at tx_relay_fanout=2"
        );

        // Verify peer 0 and peer 1 do NOT receive echo-backs.
        for (idx, rx) in peer_rxs.iter_mut().take(2).enumerate() {
            let got_tx = tokio::time::timeout(Duration::from_millis(120), async {
                while let Some(ev) = rx.recv().await {
                    if matches!(
                        ev,
                        OverlayEvent::Message {
                            message: PeerMessage::Transaction(_),
                            ..
                        }
                    ) {
                        return true;
                    }
                }
                false
            })
            .await
            .unwrap_or(false);
            assert!(
                !got_tx,
                "peer {idx} already sent shared_tx and must not receive an echo-back"
            );
        }

        // Verify exactly 2 of peers 2..5 received the relayed transaction.
        let mut received_count = 0usize;
        for rx in peer_rxs.iter_mut().skip(2) {
            let got_tx = tokio::time::timeout(Duration::from_millis(300), async {
                while let Some(ev) = rx.recv().await {
                    if let OverlayEvent::Message {
                        message: PeerMessage::Transaction(tx),
                        ..
                    } = ev
                    {
                        if tx.raw_transaction == shared_tx.raw_transaction {
                            return true;
                        }
                    }
                }
                false
            })
            .await
            .unwrap_or(false);
            if got_tx {
                received_count += 1;
            }
        }
        assert_eq!(
            received_count, 2,
            "exactly tx_relay_fanout=2 remaining peers should receive the relayed tx"
        );

        for p in peers {
            p.shutdown().await;
        }
        hub.shutdown().await;
    }

    #[tokio::test]
    async fn pending_inbound_per_ip_cap_canonicalizes_and_frees_on_drop() {
        let (pk, sk) = Seed::from_passphrase("pending-ip-cap")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut cfg = OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap());
        cfg.max_inbound_per_ip = 2;
        let (handle, _rx) = OverlayManager::start(cfg).await.unwrap();

        let ip4: IpAddr = "203.0.113.10".parse().unwrap();
        let ip6_mapped: IpAddr = "::ffff:203.0.113.10".parse().unwrap();
        let other_ip: IpAddr = "203.0.113.11".parse().unwrap();

        let g1 = try_acquire_pending_ip(&handle.inner, ip4).expect("first slot");
        let g2 =
            try_acquire_pending_ip(&handle.inner, ip6_mapped).expect("second slot same canonical");
        assert!(
            try_acquire_pending_ip(&handle.inner, ip4).is_none(),
            "third pending handshake from same canonical IP must be rejected"
        );
        let g_other = try_acquire_pending_ip(&handle.inner, other_ip).expect("distinct IP allowed");

        drop(g1);
        let g3 = try_acquire_pending_ip(&handle.inner, ip4).expect("slot freed after drop");
        drop(g2);
        drop(g3);
        drop(g_other);

        assert!(
            handle
                .inner
                .pending_inbound_by_ip
                .lock()
                .unwrap()
                .is_empty(),
            "map entry must be cleaned up when counts return to zero"
        );

        handle.shutdown().await;
    }

    #[test]
    fn ipv6_slash48_bucketing_and_accepting_reservation_enforce_per_ip_cap() {
        let ip6_a: IpAddr = "2001:db8:abcd:1::1".parse().unwrap();
        let ip6_b: IpAddr = "2001:db8:abcd:9999::ffff".parse().unwrap();
        let ip6_other: IpAddr = "2001:db8:beef:1::1".parse().unwrap();
        assert_eq!(
            normalize_inbound_ip_bucket(ip6_a),
            normalize_inbound_ip_bucket(ip6_b)
        );
        assert_ne!(
            normalize_inbound_ip_bucket(ip6_a),
            normalize_inbound_ip_bucket(ip6_other)
        );

        let table = Arc::new(RwLock::new(PeerTable::new(None, None, None)));
        let r1 = AcceptingReservation::try_acquire(&table, 16, 16, ip6_a, 2)
            .expect("first reservation in /48 allowed");
        let r2 = AcceptingReservation::try_acquire(&table, 16, 16, ip6_b, 2)
            .expect("second reservation in same /48 allowed");
        assert!(
            AcceptingReservation::try_acquire(&table, 16, 16, ip6_b, 2).is_none(),
            "third concurrent reservation in same /48 must be rejected"
        );
        let r_other = AcceptingReservation::try_acquire(&table, 16, 16, ip6_other, 2)
            .expect("different /48 allowed");
        drop(r1);
        drop(r2);
        drop(r_other);
        let tbl = table.read().unwrap();
        assert_eq!(tbl.accepting_inbound, 0);
        assert!(tbl.accepting_inbound_by_ip.is_empty());
    }

    #[tokio::test]
    async fn connect_does_not_deadlock_when_priority_lane_is_full() {
        let (server_pk, server_sk) = Seed::from_passphrase("connect-deadlock-server")
            .derive_node_keypair(xrpl_crypto::KeyType::Secp256k1)
            .unwrap();
        let mut cfg_server =
            OverlayConfig::new(server_pk, server_sk, "127.0.0.1:0".parse().unwrap());
        cfg_server.transport_mode = TransportMode::Plain;
        let (server, _server_rx) = OverlayManager::start(cfg_server).await.unwrap();
        let server_addr = server.local_addr();

        let (client_pk, client_sk) = Seed::from_passphrase("connect-deadlock-client")
            .derive_node_keypair(xrpl_crypto::KeyType::Secp256k1)
            .unwrap();
        let mut cfg_client =
            OverlayConfig::new(client_pk, client_sk, "127.0.0.1:0".parse().unwrap());
        cfg_client.transport_mode = TransportMode::Plain;
        cfg_client.event_channel_capacity = 2;
        let (client, mut client_rx) = OverlayManager::start(cfg_client).await.unwrap();

        // Saturate all 16 slots of the client's priority_tx (OverlayManager::start
        // clamps capacity to `.max(16)`) before calling client.connect() from the
        // same task that owns client_rx.
        let dummy_pk = Seed::from_passphrase("dummy-pk")
            .derive_node_keypair(xrpl_crypto::KeyType::Secp256k1)
            .unwrap()
            .0;
        let make_status = |seq| crate::peer::OverlayEvent::Message {
            peer_id: PeerId(999),
            public_key: dummy_pk,
            message: PeerMessage::StatusChange(TMStatusChange {
                new_status: None,
                new_event: None,
                ledger_seq: Some(seq),
                ledger_hash: None,
                ledger_hash_previous: None,
                network_time: None,
                first_seq: None,
                last_seq: None,
            }),
        };
        let mut dummy_shutdown = client.inner.shutdown_tx.subscribe();
        for seq in 0..16 {
            assert!(
                crate::peer::send_event_or_shutdown(
                    &client.inner.event_tx,
                    make_status(seq),
                    None,
                    &mut dummy_shutdown,
                    false
                )
                .await
            );
        }
        // Confirm priority_tx is genuinely saturated (17th send blocks).
        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                crate::peer::send_event_or_shutdown(
                    &client.inner.event_tx,
                    make_status(99),
                    None,
                    &mut dummy_shutdown,
                    false,
                ),
            )
            .await
            .is_err(),
            "priority_tx must be 100% saturated before testing connect()"
        );

        // Must complete promptly without self-deadlocking on priority_tx.reserve().
        let peer_id = tokio::time::timeout(Duration::from_secs(3), client.connect(server_addr))
            .await
            .expect("connect must not deadlock when priority_tx is saturated")
            .expect("connect succeeds");

        // Give the spawned peer session task a moment to enqueue PeerConnected into
        // lifecycle_tx, then verify PeerConnected arrives FIRST ahead of all 16
        // pre-filled StatusChange events in priority_tx.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let first = tokio::time::timeout(Duration::from_secs(2), client_rx.recv())
            .await
            .expect("PeerConnected arrives immediately")
            .expect("event present");
        match first {
            crate::peer::OverlayEvent::PeerConnected(info) => assert_eq!(info.id, peer_id),
            other => panic!("expected PeerConnected first, got {other:?}"),
        }

        client.shutdown().await;
        server.shutdown().await;
    }

    #[tokio::test]
    async fn outbound_tx_burst_coalesces_into_tm_transactions_batch() {
        let (pk_a, sk_a) = Seed::from_passphrase("tx-batch-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_b, sk_b) = Seed::from_passphrase("tx-batch-b")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.tx_batch_linger = Duration::from_millis(15);
        let mut cfg_b = OverlayConfig::new(pk_b, sk_b, "127.0.0.1:0".parse().unwrap());
        cfg_b.tx_batch_linger = Duration::from_millis(15);

        let (node_a, _rx_a) = OverlayManager::start(cfg_a).await.unwrap();
        let (node_b, mut rx_b) = OverlayManager::start(cfg_b).await.unwrap();

        let _peer_id = node_a.connect(node_b.local_addr()).await.unwrap();
        // Drain PeerConnected on node_b
        let _ = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .unwrap()
            .unwrap();

        // 1. Blast 16 unique transactions; they should coalesce into TMTransactions batch(es).
        const N: usize = 16;
        for i in 0..N {
            let tx = TMTransaction {
                raw_transaction: vec![0xAA, 0xBB, i as u8, (i as u8).wrapping_mul(7)],
                status: crate::messages::TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            };
            assert_eq!(node_a.broadcast_transaction(tx).await, 1);
        }

        let mut received_txs = 0usize;
        let mut saw_batch_frame = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while received_txs < N && tokio::time::Instant::now() < deadline {
            if let Ok(Some(OverlayEvent::Message { message, .. })) =
                tokio::time::timeout(Duration::from_millis(200), rx_b.recv()).await
            {
                match message {
                    PeerMessage::Transactions(batch) => {
                        if batch.transactions.len() > 1 {
                            saw_batch_frame = true;
                        }
                        received_txs += batch.transactions.len();
                    }
                    PeerMessage::Transaction(_) => {
                        received_txs += 1;
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(received_txs, N, "all 16 transactions must be delivered");
        assert!(
            saw_batch_frame,
            "expected burst of 16 transactions to coalesce into TMTransactions batch frame"
        );

        // 2. A lone transaction after quiet period must still emit a compact single TMTransaction.
        tokio::time::sleep(Duration::from_millis(25)).await;
        let lone_tx = TMTransaction {
            raw_transaction: vec![0xCC, 0xDD, 0xEE, 0xFF],
            status: crate::messages::TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        assert_eq!(node_a.broadcast_transaction(lone_tx).await, 1);
        let mut saw_single = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(OverlayEvent::Message { message, .. })) =
                tokio::time::timeout(Duration::from_millis(200), rx_b.recv()).await
            {
                if matches!(message, PeerMessage::Transaction(_)) {
                    saw_single = true;
                    break;
                }
            }
        }
        assert!(
            saw_single,
            "expected lone transaction to emit compact PeerMessage::Transaction"
        );

        node_a.shutdown().await;
        node_b.shutdown().await;
    }

    #[tokio::test]
    async fn priority_frame_preempts_tx_batch_linger() {
        let (pk_a, sk_a) = Seed::from_passphrase("prio-preempt-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_b, sk_b) = Seed::from_passphrase("prio-preempt-b")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        // Long linger window so we can prove priority frames do not wait for tx batch linger.
        cfg_a.tx_batch_linger = Duration::from_millis(250);
        let cfg_b = OverlayConfig::new(pk_b, sk_b, "127.0.0.1:0".parse().unwrap());

        let (node_a, _rx_a) = OverlayManager::start(cfg_a).await.unwrap();
        let (node_b, mut rx_b) = OverlayManager::start(cfg_b).await.unwrap();

        let peer_id = node_a.connect(node_b.local_addr()).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .unwrap()
            .unwrap();

        // Enqueue 1 tx (arms 250ms linger), then immediately send a priority StatusChange.
        let tx = TMTransaction {
            raw_transaction: vec![0x11, 0x22, 0x33, 0x44],
            status: crate::messages::TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        assert_eq!(node_a.broadcast_transaction(tx).await, 1);

        let t0 = std::time::Instant::now();
        let status = PeerMessage::StatusChange(TMStatusChange {
            new_status: Some(crate::messages::NodeStatus::NsValidating),
            new_event: None,
            ledger_seq: Some(42),
            ledger_hash: None,
            ledger_hash_previous: None,
            network_time: None,
            first_seq: None,
            last_seq: None,
        });
        node_a.send_to(peer_id, &status).await.unwrap();

        let ev = tokio::time::timeout(Duration::from_millis(100), rx_b.recv())
            .await
            .expect("priority StatusChange must arrive well before 250ms tx batch linger")
            .unwrap();
        assert!(
            t0.elapsed() < Duration::from_millis(100),
            "priority frame was delayed by tx linger"
        );
        match ev {
            OverlayEvent::Message {
                message: PeerMessage::StatusChange(s),
                ..
            } => assert_eq!(s.ledger_seq, Some(42)),
            other => panic!("expected priority StatusChange first, got {other:?}"),
        }

        // The lingering transaction should still flush cleanly after the linger window.
        let ev2 = tokio::time::timeout(Duration::from_secs(1), rx_b.recv())
            .await
            .expect("lingering transaction must still flush")
            .unwrap();
        assert!(matches!(
            ev2,
            OverlayEvent::Message {
                message: PeerMessage::Transaction(_),
                ..
            }
        ));

        node_a.shutdown().await;
        node_b.shutdown().await;
    }

    #[tokio::test]
    async fn rippled_peer_receives_coalesced_individual_tm_transactions() {
        let (pk_a, sk_a) = Seed::from_passphrase("rippled-compat-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_b, sk_b) = Seed::from_passphrase("rippled-compat-b")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.tx_batch_linger = Duration::from_millis(15);
        let mut cfg_b = OverlayConfig::new(pk_b, sk_b, "127.0.0.1:0".parse().unwrap());
        // Simulate a C++ rippled peer that has not negotiated `txrr=1`.
        cfg_b.user_agent = "rippled-3.4.1".to_owned();

        let (node_a, _rx_a) = OverlayManager::start(cfg_a).await.unwrap();
        let (node_b, mut rx_b) = OverlayManager::start(cfg_b).await.unwrap();

        let _peer_id = node_a.connect(node_b.local_addr()).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .unwrap()
            .unwrap();

        const N: usize = 12;
        for i in 0..N {
            let tx = TMTransaction {
                raw_transaction: vec![0xDE, 0xAD, i as u8, 0x01],
                status: crate::messages::TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            };
            assert_eq!(node_a.broadcast_transaction(tx).await, 1);
        }

        let mut singles = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while singles < N && tokio::time::Instant::now() < deadline {
            if let Ok(Some(OverlayEvent::Message { message, .. })) =
                tokio::time::timeout(Duration::from_millis(200), rx_b.recv()).await
            {
                match message {
                    PeerMessage::Transaction(_) => singles += 1,
                    PeerMessage::Transactions(_) => {
                        panic!("must not emit unnegotiated TMTransactions (64) to rippled peer")
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(
            singles, N,
            "all 12 transactions must arrive as individual TMTransaction frames"
        );

        node_a.shutdown().await;
        node_b.shutdown().await;
    }

    #[tokio::test]
    async fn txrr2_two_peer_negotiation_suppresses_seen_pulls_unseen_and_blocks_amplification() {
        use crate::handshake::short_tx_id;
        use crate::messages::TMGetShortTxs;

        let (pk_a, sk_a) = Seed::from_passphrase("txrr2-2peer-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_b, sk_b) = Seed::from_passphrase("txrr2-2peer-b")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let (node_a, mut rx_a) = OverlayManager::start(OverlayConfig::new(
            pk_a,
            sk_a,
            "127.0.0.1:0".parse().unwrap(),
        ))
        .await
        .unwrap();
        let (node_b, mut rx_b) = OverlayManager::start(OverlayConfig::new(
            pk_b,
            sk_b,
            "127.0.0.1:0".parse().unwrap(),
        ))
        .await
        .unwrap();

        let a_to_b = node_a.connect(node_b.local_addr()).await.unwrap();
        let b_to_a = loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
                .await
                .unwrap()
                .unwrap();
            if let OverlayEvent::PeerConnected(info) = ev {
                break info.id;
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(2), rx_a.recv())
            .await
            .unwrap()
            .unwrap();

        // Both peers negotiated txrr2=1 and derived identical per-link SipHash keys.
        assert_eq!(node_a.gossip_stats().txrr2_peers, 1);
        assert_eq!(node_b.gossip_stats().txrr2_peers, 1);
        let key_a = node_a
            .peer_txrr2_key(a_to_b)
            .expect("node_a should have txrr2 key");
        let key_b = node_b
            .peer_txrr2_key(b_to_a)
            .expect("node_b should have txrr2 key");
        assert_eq!(key_a, key_b);

        // 1. Seed `seen_tx` on node_b so node_b already knows it; then node_a lazily announces it.
        let seen_tx = TMTransaction {
            raw_transaction: vec![0xAA; 128],
            status: crate::messages::TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        // Broadcast on node_b's local cache by having node_b broadcast (or mark seen) via
        // sending to a dummy or direct relay_transaction(Some(b_to_a), ...) so it doesn't
        // actually send to node_a, only records in node_b's dedup + known_short_ids!
        assert_eq!(
            node_b
                .relay_transaction(Some(b_to_a), seen_tx.clone())
                .await,
            0
        );

        assert!(node_a.announce_short_tx(a_to_b, &seen_tx));
        tokio::time::timeout(Duration::from_secs(2), async {
            while node_b.gossip_stats().txrr2_short_ids_suppressed_total < 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("node_b must suppress already-seen short ID");
        assert_eq!(node_b.gossip_stats().txrr2_short_ids_pulled_total, 0);
        assert_eq!(node_b.gossip_stats().txrr2_estimated_bytes_saved, 412);
        assert_eq!(node_a.gossip_stats().txrr2_short_ids_sent_total, 1);

        // 2. Announce `unseen_tx` from node_a -> node_b pulls via TMGetShortTxs -> TMTransactions.
        let unseen_tx = TMTransaction {
            raw_transaction: vec![0xBB; 192],
            status: crate::messages::TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        assert!(node_a.announce_short_tx(a_to_b, &unseen_tx));

        let pulled = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(ev) = rx_b.recv().await {
                if let OverlayEvent::Message {
                    message: PeerMessage::Transactions(batch),
                    ..
                } = ev
                {
                    if batch
                        .transactions
                        .iter()
                        .any(|t| t.raw_transaction == unseen_tx.raw_transaction)
                    {
                        return true;
                    }
                }
            }
            false
        })
        .await
        .expect("node_b must pull unseen tx via TMGetShortTxs -> TMTransactions");
        assert!(pulled);
        assert_eq!(node_b.gossip_stats().txrr2_short_ids_pulled_total, 1);

        // 3. Anti-amplification: node_b requests an unannounced short ID AND re-requests
        //    the already-pulled `unseen_tx` short ID -> node_a must return 0 frames!
        let unannounced_tx = TMTransaction {
            raw_transaction: vec![0xCC; 160],
            status: crate::messages::TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        // Cache unannounced_tx on node_a without announcing it to node_b.
        assert_eq!(
            node_a
                .relay_transaction(Some(a_to_b), unannounced_tx.clone())
                .await,
            0
        );
        let unannounced_sid = short_tx_id(&key_b, &unannounced_tx.transaction_id());
        let duplicate_pulled_sid = short_tx_id(&key_b, &unseen_tx.transaction_id());
        node_b
            .send_to(
                b_to_a,
                &PeerMessage::GetShortTxs(TMGetShortTxs {
                    short_ids: vec![unannounced_sid, duplicate_pulled_sid],
                }),
            )
            .await
            .unwrap();

        let got_unexpected = tokio::time::timeout(Duration::from_millis(150), async {
            while let Some(ev) = rx_b.recv().await {
                if matches!(
                    ev,
                    OverlayEvent::Message {
                        message: PeerMessage::Transactions(_) | PeerMessage::Transaction(_),
                        ..
                    }
                ) {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        assert!(
            !got_unexpected,
            "unannounced and duplicate TMGetShortTxs pulls must be rejected (anti-amplification)"
        );

        node_a.shutdown().await;
        node_b.shutdown().await;
    }

    #[tokio::test]
    async fn legacy_peer_without_txrr2_never_receives_short_tx_frames() {
        let (pk_hub, sk_hub) = Seed::from_passphrase("txrr2-legacy-hub")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_leg, sk_leg) = Seed::from_passphrase("txrr2-legacy-peer")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let mut hub_cfg = OverlayConfig::new(pk_hub, sk_hub, "127.0.0.1:0".parse().unwrap());
        hub_cfg.tx_batch_linger = Duration::ZERO;
        let (hub, mut hub_rx) = OverlayManager::start(hub_cfg).await.unwrap();

        let mut leg_cfg = OverlayConfig::new(pk_leg, sk_leg, "127.0.0.1:0".parse().unwrap());
        leg_cfg.txrr2_enabled = false;
        leg_cfg.user_agent = "rippled-3.4.1".to_owned();
        let (legacy, mut leg_rx) = OverlayManager::start(leg_cfg).await.unwrap();

        let _pid = hub.connect(legacy.local_addr()).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), hub_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), leg_rx.recv())
            .await
            .unwrap()
            .unwrap();

        // Neither side negotiated txrr2=1.
        assert_eq!(hub.gossip_stats().txrr2_peers, 0);
        assert_eq!(legacy.gossip_stats().txrr2_peers, 0);

        let tx = TMTransaction {
            raw_transaction: vec![0x77; 96],
            status: crate::messages::TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        assert_eq!(hub.relay_transaction(None, tx.clone()).await, 1);

        let got_tx = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(ev) = leg_rx.recv().await {
                if let OverlayEvent::Message { message, .. } = ev {
                    match message {
                        PeerMessage::Transaction(got) => {
                            assert_eq!(got.raw_transaction, tx.raw_transaction);
                            return true;
                        }
                        PeerMessage::HaveShortTxs(_) | PeerMessage::GetShortTxs(_) => {
                            panic!("legacy peer must never receive txrr2 short-tx frames");
                        }
                        _ => {}
                    }
                }
            }
            false
        })
        .await
        .expect("legacy peer must receive standard TMTransaction");
        assert!(got_tx);
        assert_eq!(hub.gossip_stats().txrr2_short_ids_sent_total, 0);

        hub.shutdown().await;
        legacy.shutdown().await;
    }

    #[tokio::test]
    async fn writer_task_does_not_starve_bulk_get_ledger_under_continuous_tx_traffic() {
        let (pk_a, sk_a) = Seed::from_passphrase("writer-fairness-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_b, sk_b) = Seed::from_passphrase("writer-fairness-b")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.tx_batch_linger = Duration::ZERO;
        cfg_a.write_queue_capacity = 64;
        let (node_a, mut rx_a) = OverlayManager::start(cfg_a).await.unwrap();
        let (node_b, mut rx_b) = OverlayManager::start(OverlayConfig::new(
            pk_b,
            sk_b,
            "127.0.0.1:0".parse().unwrap(),
        ))
        .await
        .unwrap();

        let a_to_b = node_a.connect(node_b.local_addr()).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), rx_a.recv())
            .await
            .unwrap()
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .unwrap()
            .unwrap();

        // Continuously keep tx_batch_rx populated while requesting both a bulk LiTxNode
        // TMGetLedger and a priority LiTsCandidate TMGetLedger.
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_tx = Arc::clone(&stop);
        let node_a_tx = node_a.clone();
        let tx_flood = tokio::spawn(async move {
            let mut seq = 0u64;
            while !stop_tx.load(Ordering::Relaxed) {
                seq += 1;
                let mut raw = vec![0xAB; 128];
                raw[..8].copy_from_slice(&seq.to_le_bytes());
                let tx = TMTransaction {
                    raw_transaction: raw,
                    status: crate::messages::TransactionStatus::TsNew,
                    receive_timestamp: None,
                    deferred: None,
                };
                let _ = node_a_tx.broadcast(&PeerMessage::Transaction(tx)).await;
                tokio::task::yield_now().await;
            }
        });

        // Let tx traffic saturate tx_batch_rx first.
        tokio::time::sleep(Duration::from_millis(20)).await;

        let bulk_req = TMGetLedger {
            itype: crate::messages::TMLedgerInfoType::LiTxNode,
            ltype: None,
            ledger_hash: Some(Hash256([0x11; 32])),
            ledger_seq: Some(42),
            node_ids: vec![[0u8; 33]],
            request_cookie: Some(101),
            query_type: None,
            query_depth: None,
        };
        let prio_req = TMGetLedger {
            itype: crate::messages::TMLedgerInfoType::LiTsCandidate,
            ltype: None,
            ledger_hash: Some(Hash256([0x22; 32])),
            ledger_seq: None,
            node_ids: vec![[0u8; 33]],
            request_cookie: Some(202),
            query_type: None,
            query_depth: None,
        };
        node_a.request_ledger(a_to_b, bulk_req).await.unwrap();
        node_a.request_ledger(a_to_b, prio_req).await.unwrap();

        let (mut got_bulk, mut got_prio) = (false, false);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !(got_bulk && got_prio) {
                if let Some(OverlayEvent::Message {
                    message: PeerMessage::GetLedger(req),
                    ..
                }) = rx_b.recv().await
                {
                    if req.request_cookie == Some(101) {
                        got_bulk = true;
                    } else if req.request_cookie == Some(202) {
                        got_prio = true;
                    }
                }
            }
        })
        .await
        .expect("both bulk and priority TMGetLedger must be delivered before tx traffic ceases");

        stop.store(true, Ordering::Relaxed);
        let _ = tx_flood.await;
        node_a.shutdown().await;
        node_b.shutdown().await;
    }

    #[tokio::test]
    async fn writer_task_does_not_starve_short_id_rx_under_continuous_tx_or_bulk_traffic() {
        let (pk_a, sk_a) = Seed::from_passphrase("writer-short-id-fairness-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_b, sk_b) = Seed::from_passphrase("writer-short-id-fairness-b")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.tx_batch_linger = Duration::ZERO;
        cfg_a.write_queue_capacity = 64;
        let (node_a, mut rx_a) = OverlayManager::start(cfg_a).await.unwrap();
        let (node_b, mut rx_b) = OverlayManager::start(OverlayConfig::new(
            pk_b,
            sk_b,
            "127.0.0.1:0".parse().unwrap(),
        ))
        .await
        .unwrap();

        let a_to_b = node_a.connect(node_b.local_addr()).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), rx_a.recv())
            .await
            .unwrap()
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .unwrap()
            .unwrap();

        // Drain node_b's event receiver in the background so TCP backpressure does not stall.
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_drain = Arc::clone(&stop);
        let drain_b = tokio::spawn(async move {
            while !stop_drain.load(Ordering::Relaxed) {
                if tokio::time::timeout(Duration::from_millis(20), rx_b.recv())
                    .await
                    .is_ok_and(|ev| ev.is_none())
                {
                    break;
                }
            }
        });

        // Continuously saturate BOTH tx_batch_rx and bulk_write_rx on node A -> node B.
        let stop_flood = Arc::clone(&stop);
        let node_a_flood = node_a.clone();
        let flood_task = tokio::spawn(async move {
            let mut seq = 0u64;
            while !stop_flood.load(Ordering::Relaxed) {
                seq += 1;
                let mut raw = vec![0xCD; 128];
                raw[..8].copy_from_slice(&seq.to_le_bytes());
                let tx = TMTransaction {
                    raw_transaction: raw,
                    status: crate::messages::TransactionStatus::TsNew,
                    receive_timestamp: None,
                    deferred: None,
                };
                let _ = node_a_flood.broadcast(&PeerMessage::Transaction(tx)).await;
                let bulk_req = TMGetLedger {
                    itype: crate::messages::TMLedgerInfoType::LiTxNode,
                    ltype: None,
                    ledger_hash: Some(Hash256([0x33; 32])),
                    ledger_seq: Some(seq as u32),
                    node_ids: vec![[0u8; 33]],
                    request_cookie: Some(seq),
                    query_type: None,
                    query_depth: None,
                };
                let _ = node_a_flood.request_ledger(a_to_b, bulk_req).await;
                tokio::task::yield_now().await;
            }
        });

        // Let tx_batch_rx and bulk_write_rx saturate first.
        tokio::time::sleep(Duration::from_millis(20)).await;

        let short_tx = TMTransaction {
            raw_transaction: vec![0x77; 96],
            status: crate::messages::TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        assert!(
            node_a.announce_short_tx(a_to_b, &short_tx),
            "node A must be txrr2=1 and enqueue short tx announcement"
        );

        // Node A must flush the TMHaveShortTxs frame and node B must receive/pull it
        // within 250ms while tx_batch_rx and bulk_write_rx traffic is still active.
        tokio::time::timeout(Duration::from_millis(250), async {
            loop {
                if node_a.gossip_stats().txrr2_short_ids_sent_total >= 1
                    && node_b.gossip_stats().txrr2_short_ids_pulled_total >= 1
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect(
            "TMHaveShortTxs must be flushed and received promptly under continuous tx/bulk traffic",
        );

        stop.store(true, Ordering::Relaxed);
        let _ = flood_task.await;
        let _ = drain_b.await;
        node_a.shutdown().await;
        node_b.shutdown().await;
    }

    #[tokio::test]
    async fn cancelling_register_authenticated_peer_does_not_leak_peer_slot() {
        let (local_pk, local_sk) = Seed::from_passphrase("cancel-reg-local")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (remote_pk, _) = Seed::from_passphrase("cancel-reg-remote")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let mut cfg = OverlayConfig::new(local_pk, local_sk, "127.0.0.1:0".parse().unwrap());
        cfg.transport_mode = TransportMode::Plain;
        cfg.max_peers = 1;
        let (handle, _events) = OverlayManager::start(cfg).await.unwrap();

        // Hold `inner.tasks` so `register_authenticated_peer` inserts the peer into
        // `by_id` / `by_pubkey` and then suspends at `inner.tasks.lock().await`.
        let tasks_guard = handle.inner.tasks.lock().await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_fut = tokio::net::TcpStream::connect(addr);
        let (server_res, client_res) = tokio::join!(listener.accept(), client_fut);
        let (_server_stream, _) = server_res.unwrap();
        let client_stream = client_res.unwrap();

        let handshake = crate::handshake::PeerHandshakeInfo {
            protocol_version: crate::handshake::ProtocolVersion::V2_3,
            public_key: remote_pk,
            closed_ledger: None,
            previous_ledger: None,
            user_agent: Some("test-peer/1.0".to_owned()),
            network_id: None,
            network_time: None,
            instance_cookie: None,
            txrr2_enabled: false,
            txzstd_enabled: false,
            crawl_public: false,
            shared_cookie: Hash256([0x11; 32]),
        };

        let cancelled = tokio::time::timeout(
            Duration::from_millis(25),
            register_authenticated_peer(
                &handle.inner,
                PeerStream::Plain(client_stream),
                None,
                addr,
                PeerDirection::Outbound,
                handshake.clone(),
                BytesMut::new(),
                None,
            ),
        )
        .await;
        assert!(
            cancelled.is_err(),
            "register_authenticated_peer should have timed out while tasks mutex was held"
        );

        // Dropping the cancelled future must immediately clean up `by_id` and `by_pubkey`.
        {
            let tbl = handle.inner.table.read().unwrap();
            assert!(
                tbl.by_id.is_empty(),
                "cancelled registration must not leak peer slot in by_id"
            );
            assert!(
                tbl.by_pubkey.is_empty(),
                "cancelled registration must not leak peer slot in by_pubkey"
            );
        }

        // Also verify `run_peer_session` itself cleans up if `ready_tx` is dropped directly.
        let (srv2_res, cli2_res) =
            tokio::join!(listener.accept(), tokio::net::TcpStream::connect(addr));
        let (_srv2, _) = srv2_res.unwrap();
        let cli2 = cli2_res.unwrap();
        let (peer_id, ready_tx, join) = {
            let mut tbl = handle.inner.table.write().unwrap();
            let pid = PeerId(tbl.next_id);
            tbl.next_id += 1;
            let (ph, info, rtx, jh) = create_and_spawn_peer(PeerSessionArgs {
                peer_id: pid,
                addr,
                direction: PeerDirection::Outbound,
                tls: false,
                tls_version: None,
                handshake,
                leftover: BytesMut::new(),
                stream: PeerStream::Plain(cli2),
                ping_interval: handle.inner.config.ping_interval,
                ping_timeout: handle.inner.config.ping_timeout,
                write_queue_capacity: handle.inner.config.write_queue_capacity,
                write_queue_max_bytes: handle.inner.config.write_queue_max_bytes,
                subsecond_bulk_isolation: handle.inner.config.subsecond_bulk_isolation,
                inbound_bulk_write_sem: None,
                global_bulk_write_sem: Arc::clone(&handle.inner.global_bulk_write_sem),
                tx_batch_linger: handle.inner.config.tx_batch_linger,
                max_tx_admit_per_sec: handle.inner.config.max_tx_admit_per_sec,
                event_tx: handle.inner.event_tx.clone(),
                table: Arc::clone(&handle.inner.table),
                pings_sent: Arc::clone(&handle.inner.pings_sent),
                gossip_stats: Arc::clone(&handle.inner.gossip_stats),
                manager_shutdown_rx: handle.inner.shutdown_tx.subscribe(),
                verify_consensus_signatures: false,
                drop_inbound_transactions: false,
                drop_inbound_proposals: false,
                tx_dedup: None,
                recent_tx_cache: handle.inner.recent_tx_cache.clone(),
                trusted_signers: Arc::clone(&handle.inner.trusted_signers),
                consensus_dedup: Arc::clone(&handle.inner.consensus_dedup),
            });
            tbl.by_pubkey.insert(info.public_key, pid);
            tbl.by_id.insert(pid, ph);
            (pid, rtx, jh)
        };
        drop(ready_tx);
        join.await.unwrap();
        {
            let tbl = handle.inner.table.read().unwrap();
            assert!(!tbl.by_id.contains_key(&peer_id));
            assert!(!tbl.by_pubkey.contains_key(&remote_pk));
        }

        drop(tasks_guard);
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn slow_peers_cannot_starve_honest_peer_bulk_reserve_or_get_ledger() {
        let (pk_a, sk_a) = Seed::from_passphrase("starve-test-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_s1, sk_s1) = Seed::from_passphrase("starve-test-slow1")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_s2, sk_s2) = Seed::from_passphrase("starve-test-slow2")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_s3, sk_s3) = Seed::from_passphrase("starve-test-slow3")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_ok, sk_ok) = Seed::from_passphrase("starve-test-honest")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let per_peer_budget = 2 * 1024 * 1024;
        let global_budget = 2 * per_peer_budget;
        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.write_queue_capacity = 256;
        cfg_a.write_queue_max_bytes = per_peer_budget;
        cfg_a.global_write_queue_max_bytes = global_budget;
        let (node_a, _rx_a) = OverlayManager::start(cfg_a).await.unwrap();

        // Spawn 3 non-reading peers so their combined bulk queues exhaust the 4 MiB global
        // semaphore (each peer has a 256 KiB reserve and draws up to 1.75 MiB from global).
        let mut slow_drops = Vec::new();
        let mut slow_tasks = Vec::new();
        let mut slow_ids = Vec::new();
        for (pk, sk) in [(pk_s1, sk_s1), (pk_s2, sk_s2), (pk_s3, sk_s3)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (drop_tx, drop_rx) = tokio::sync::oneshot::channel::<()>();
            let task = tokio::spawn(async move {
                let (mut s, remote) = listener.accept().await.unwrap();
                let local = s.local_addr().unwrap();
                let hs = HandshakeConfig::new(pk, sk);
                let _ = crate::handshake::perform_inbound_handshake(&mut s, local, remote, &hs)
                    .await
                    .unwrap();
                let _ = drop_rx.await;
                drop(s);
            });
            let pid = node_a.connect(addr).await.unwrap();
            slow_drops.push(drop_tx);
            slow_tasks.push(task);
            slow_ids.push(pid);
        }

        let big_data = PeerMessage::LedgerData(crate::messages::TMLedgerData {
            ledger_hash: Hash256([0x22; 32]),
            ledger_seq: 1,
            info_type: crate::messages::TMLedgerInfoType::LiAsNode,
            nodes: vec![crate::messages::TMLedgerNode {
                nodedata: vec![0xABu8; 512 * 1024],
                nodeid: Some(vec![0u8; 33]),
                id: None,
                depth: None,
            }],
            request_cookie: None,
            error: None,
        });

        for &pid in &slow_ids {
            for _ in 0..32 {
                if matches!(
                    node_a.send_to(pid, &big_data).await,
                    Err(OverlayError::WriteQueueFull)
                ) {
                    break;
                }
            }
        }
        assert!(
            node_a.inner.global_bulk_write_sem.available_permits() < 512 * 1024,
            "slow peers should saturate the global bulk semaphore"
        );

        // Connect a healthy peer (also held open without reading so frames stay queued).
        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = ok_listener.local_addr().unwrap();
        let (ok_drop_tx, ok_drop_rx) = tokio::sync::oneshot::channel::<()>();
        let ok_task = tokio::spawn(async move {
            let (mut s, remote) = ok_listener.accept().await.unwrap();
            let local = s.local_addr().unwrap();
            let hs = HandshakeConfig::new(pk_ok, sk_ok);
            let _ = crate::handshake::perform_inbound_handshake(&mut s, local, remote, &hs)
                .await
                .unwrap();
            let _ = ok_drop_rx.await;
            drop(s);
        });
        let peer_ok = node_a.connect(ok_addr).await.unwrap();

        // Healthy peer retains at least its 64 KiB+ per-peer reserve even under global pressure.
        assert!(
            node_a.remaining_bulk_write_budget(peer_ok) >= 64 * 1024,
            "honest peer must retain at least 64 KiB bulk budget, got {}",
            node_a.remaining_bulk_write_budget(peer_ok)
        );

        // Small outbound TMGetLedger(LiAsNode) succeeds.
        let get_req = crate::messages::TMGetLedger {
            itype: crate::messages::TMLedgerInfoType::LiAsNode,
            ltype: None,
            ledger_hash: Some(Hash256([0x33; 32])),
            ledger_seq: Some(42),
            node_ids: vec![[0u8; 33]],
            request_cookie: Some(7),
            query_type: None,
            query_depth: Some(1),
        };
        node_a
            .request_ledger(peer_ok, get_req.clone())
            .await
            .expect("request_ledger(LiAsNode) to honest peer must succeed");

        // Small send_ledger_data succeeds using the per-peer reserve.
        let small_reply = crate::messages::TMLedgerData {
            ledger_hash: Hash256([0x33; 32]),
            ledger_seq: 42,
            info_type: crate::messages::TMLedgerInfoType::LiAsNode,
            nodes: vec![crate::messages::TMLedgerNode {
                nodedata: vec![0x55u8; 16 * 1024],
                nodeid: Some(vec![0u8; 33]),
                id: None,
                depth: None,
            }],
            request_cookie: Some(7),
            error: None,
        };
        node_a
            .send_ledger_data(peer_ok, small_reply)
            .await
            .expect("small send_ledger_data to honest peer must succeed");

        for tx in slow_drops {
            let _ = tx.send(());
        }
        let _ = ok_drop_tx.send(());
        for pid in slow_ids {
            let _ = node_a.disconnect(pid).await;
        }
        let _ = node_a.disconnect(peer_ok).await;
        for t in slow_tasks {
            let _ = t.await;
        }
        let _ = ok_task.await;
        node_a.shutdown().await;
    }

    #[test]
    fn select_legacy_relay_peers_prioritizes_outbound_ahead_of_inbound() {
        let base = vec![
            (PeerId(10), PeerDirection::Inbound, 10u64),
            (PeerId(11), PeerDirection::Inbound, 11),
            (PeerId(2), PeerDirection::Outbound, 2),
            (PeerId(12), PeerDirection::Inbound, 12),
            (PeerId(1), PeerDirection::Outbound, 1),
            (PeerId(13), PeerDirection::Inbound, 13),
            (PeerId(3), PeerDirection::Outbound, 3),
        ];

        // When fanout > outbound_count, all outbound peers are included first,
        // paired with rotating inbound peers, and remaining inbound peers stay as fallback.
        for seed in 0..8 {
            let mut peers = base.clone();
            select_legacy_relay_peers(&mut peers, 5, seed);
            assert_eq!(peers.len(), 7);
            assert!(peers[..3]
                .iter()
                .all(|(_, d, _)| *d == PeerDirection::Outbound));
            assert!(peers[3..5]
                .iter()
                .all(|(_, d, _)| *d == PeerDirection::Inbound));
            assert!(peers[5..]
                .iter()
                .all(|(_, d, _)| *d == PeerDirection::Inbound));
        }

        // When fanout == 2 (< outbound_count), 1 outbound + 1 rotating inbound are in the
        // primary window, with remaining outbound then inbound peers retained as fallback.
        let mut seen_inbound_in_primary = std::collections::HashSet::new();
        for seed in 0..4 {
            let mut peers = base.clone();
            select_legacy_relay_peers(&mut peers, 2, seed);
            assert_eq!(peers.len(), 7);
            assert_eq!(peers[0].1, PeerDirection::Outbound);
            assert_eq!(peers[1].1, PeerDirection::Inbound);
            seen_inbound_in_primary.insert(peers[1].0);
            assert!(peers[2..4]
                .iter()
                .all(|(_, d, _)| *d == PeerDirection::Outbound));
            assert!(peers[4..]
                .iter()
                .all(|(_, d, _)| *d == PeerDirection::Inbound));
        }
        assert_eq!(seen_inbound_in_primary.len(), 4);

        // With 16+ outbound peers and >=1 inbound peer at fanout=16, at least 1 rotating
        // inbound peer (up to fanout/4 = 4) always enters the primary eager-push window.
        let mut many_peers = Vec::new();
        for i in 1..=20u64 {
            many_peers.push((PeerId(i), PeerDirection::Outbound, i));
        }
        for i in 100..=105u64 {
            many_peers.push((PeerId(i), PeerDirection::Inbound, i));
        }
        let mut rotated_inbound = std::collections::HashSet::new();
        for seed in 0..6 {
            let mut peers = many_peers.clone();
            select_legacy_relay_peers(&mut peers, 16, seed);
            assert_eq!(peers.len(), 26);
            assert!(peers[..12]
                .iter()
                .all(|(_, d, _)| *d == PeerDirection::Outbound));
            assert!(peers[12..16]
                .iter()
                .all(|(_, d, _)| *d == PeerDirection::Inbound));
            for (id, _, _) in &peers[12..16] {
                rotated_inbound.insert(*id);
            }
            assert!(peers[16..24]
                .iter()
                .all(|(_, d, _)| *d == PeerDirection::Outbound));
            assert!(peers[24..]
                .iter()
                .all(|(_, d, _)| *d == PeerDirection::Inbound));
        }
        assert_eq!(rotated_inbound.len(), 6);

        // With 18 outbound peers and 1 inbound peer at fanout=16, that inbound peer is
        // still included in the primary window (15 outbound + 1 inbound).
        let mut one_in = (1..=18u64)
            .map(|i| (PeerId(i), PeerDirection::Outbound, i))
            .collect::<Vec<_>>();
        one_in.push((PeerId(200), PeerDirection::Inbound, 200));
        select_legacy_relay_peers(&mut one_in, 16, 3);
        assert_eq!(one_in.len(), 19);
        assert!(one_in[..15]
            .iter()
            .all(|(_, d, _)| *d == PeerDirection::Outbound));
        assert_eq!(one_in[15].0, PeerId(200));
        assert_eq!(one_in[15].1, PeerDirection::Inbound);

        // When fanout == 0, all peers are retained with outbound peers ordered first.
        let mut peers = base;
        select_legacy_relay_peers(&mut peers, 0, 7);
        assert_eq!(peers.len(), 7);
        assert!(peers[..3]
            .iter()
            .all(|(_, d, _)| *d == PeerDirection::Outbound));
        assert!(peers[3..]
            .iter()
            .all(|(_, d, _)| *d == PeerDirection::Inbound));
    }

    #[tokio::test]
    async fn legacy_relay_falls_back_when_outbound_peer_queue_is_full() {
        let (pk_a, sk_a) = Seed::from_passphrase("fallback-node-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_slow, sk_slow) = Seed::from_passphrase("fallback-slow-out")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_fast, sk_fast) = Seed::from_passphrase("fallback-fast-out")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_in, sk_in) = Seed::from_passphrase("fallback-fast-in")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.txrr2_enabled = false;
        cfg_a.tx_relay_fanout = 2;
        cfg_a.tx_batch_linger = Duration::ZERO;
        cfg_a.write_queue_capacity = 8;
        cfg_a.write_queue_max_bytes = 64 * 1024;
        cfg_a.global_write_queue_max_bytes = 1024 * 1024;
        let (node_a, _rx_a) = OverlayManager::start(cfg_a).await.unwrap();
        let addr_a = node_a.local_addr();

        // Slow outbound peer: accepts handshake and never reads.
        let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_addr = slow_listener.local_addr().unwrap();
        let (slow_drop_tx, slow_drop_rx) = tokio::sync::oneshot::channel::<()>();
        let slow_task = tokio::spawn(async move {
            let (mut s, remote) = slow_listener.accept().await.unwrap();
            let local = s.local_addr().unwrap();
            let mut hs = HandshakeConfig::new(pk_slow, sk_slow);
            hs.txrr2_enabled = false;
            let _ = crate::handshake::perform_inbound_handshake(&mut s, local, remote, &hs)
                .await
                .unwrap();
            let _ = slow_drop_rx.await;
            drop(s);
        });
        let slow_id = node_a.connect(slow_addr).await.unwrap();

        // Healthy outbound peer.
        let mut cfg_fast = OverlayConfig::new(pk_fast, sk_fast, "127.0.0.1:0".parse().unwrap());
        cfg_fast.txrr2_enabled = false;
        let (node_fast, _rx_fast) = OverlayManager::start(cfg_fast).await.unwrap();
        let _fast_id = node_a.connect(node_fast.local_addr()).await.unwrap();

        // Healthy inbound peer.
        let mut cfg_in = OverlayConfig::new(pk_in, sk_in, "127.0.0.1:0".parse().unwrap());
        cfg_in.txrr2_enabled = false;
        let (node_in, _rx_in) = OverlayManager::start(cfg_in).await.unwrap();
        let _ = node_in.connect(addr_a).await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while node_a.peer_count().await < 3 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(node_a.peer_count().await, 3);

        // Saturate slow_id's per-peer write queue so try_send_tx returns WriteQueueFull.
        let mut saturated = false;
        for i in 0..128u32 {
            let mut raw = vec![0x5Au8; 16 * 1024];
            raw[..4].copy_from_slice(&i.to_le_bytes());
            let msg = PeerMessage::Transaction(TMTransaction {
                raw_transaction: raw,
                status: crate::messages::TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            });
            if matches!(
                node_a.send_to(slow_id, &msg).await,
                Err(OverlayError::WriteQueueFull)
            ) {
                saturated = true;
                break;
            }
        }
        assert!(saturated, "slow outbound peer queue should saturate");

        // Relaying multiple distinct txs (covering both rotation orders where slow_id is in the
        // primary window) must always fall back to the remaining healthy candidate and hit fanout=2.
        for i in 0..8u32 {
            let mut raw = vec![0x77u8; 256];
            raw[..4].copy_from_slice(&i.to_le_bytes());
            let tx = TMTransaction {
                raw_transaction: raw,
                status: crate::messages::TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            };
            let outcome = node_a.relay_transaction_outcome(None, tx).await;
            assert_eq!(
                outcome.sent, 2,
                "relay_transaction_outcome must fall back past full outbound peer (tx {i})"
            );
        }

        // Same fallback behavior for broadcast_transactions.
        let batch: Vec<TMTransaction> = (100..104u32)
            .map(|i| {
                let mut raw = vec![0x88u8; 256];
                raw[..4].copy_from_slice(&i.to_le_bytes());
                TMTransaction {
                    raw_transaction: raw,
                    status: crate::messages::TransactionStatus::TsNew,
                    receive_timestamp: None,
                    deferred: None,
                }
            })
            .collect();
        let batch_sent = node_a.broadcast_transactions(batch).await;
        assert_eq!(
            batch_sent, 8,
            "broadcast_transactions must fall back past full outbound peer for all 4 txs"
        );

        let _ = slow_drop_tx.send(());
        node_a.shutdown().await;
        node_fast.shutdown().await;
        node_in.shutdown().await;
        let _ = slow_task.await;
    }

    #[tokio::test]
    async fn subsecond_slow_inbound_peers_cannot_starve_honest_peers_or_exhaust_global_budget() {
        let (pk_a, sk_a) = Seed::from_passphrase("subsec-inbound-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_honest_out, sk_honest_out) = Seed::from_passphrase("subsec-honest-out")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_honest_in, sk_honest_in) = Seed::from_passphrase("subsec-honest-in")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.txrr2_enabled = false;
        cfg_a.tx_relay_fanout = 0;
        cfg_a.max_tx_admit_per_sec = 16_384;
        cfg_a.tx_batch_linger = Duration::from_millis(2);
        cfg_a.write_queue_capacity = 512;
        cfg_a.write_queue_max_bytes = 32 * 1024 * 1024;
        cfg_a.global_write_queue_max_bytes = 128 * 1024 * 1024;
        cfg_a.subsecond_bulk_isolation = true;
        let (node_a, _rx_a) = OverlayManager::start(cfg_a).await.unwrap();
        let addr_a = node_a.local_addr();

        // Connect 5 slow/non-reading inbound peers.
        let mut slow_drops = Vec::new();
        let mut slow_tasks = Vec::new();
        for i in 0..5u8 {
            let (pk, sk) = Seed::from_passphrase(&format!("subsec-slow-in-{i}"))
                .derive_node_keypair(KeyType::Secp256k1)
                .unwrap();
            let (drop_tx, drop_rx) = tokio::sync::oneshot::channel::<()>();
            let task = tokio::spawn(async move {
                let mut s = TcpStream::connect(addr_a).await.unwrap();
                let local = s.local_addr().unwrap();
                let remote = s.peer_addr().unwrap();
                let mut hs = HandshakeConfig::new(pk, sk);
                hs.txrr2_enabled = false;
                let _ = perform_outbound_handshake(&mut s, local, remote, &hs)
                    .await
                    .unwrap();
                let _ = drop_rx.await;
                drop(s);
            });
            slow_drops.push(drop_tx);
            slow_tasks.push(task);
        }

        // Wait for all 5 slow inbound peers to register.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while node_a.peer_count().await < 5 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(node_a.peer_count().await, 5);

        // Flood transactions until the 5 slow inbound peers saturate the inbound global share.
        for i in 0..256u32 {
            let mut raw = vec![0x42u8; 256 * 1024];
            raw[..4].copy_from_slice(&i.to_le_bytes());
            let tx = TMTransaction {
                raw_transaction: raw,
                status: crate::messages::TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            };
            let _ = node_a.relay_transaction(None, tx).await;
            let inbound_sem = &node_a.inner.inbound_bulk_write_sem;
            if inbound_sem.available_permits() < 512 * 1024 {
                break;
            }
        }
        let inbound_sem = &node_a.inner.inbound_bulk_write_sem;
        assert!(
            inbound_sem.available_permits() < 512 * 1024,
            "5 slow inbound peers should saturate the inbound bulk write cap"
        );
        assert!(
            node_a.inner.global_bulk_write_sem.available_permits() >= 64 * 1024 * 1024,
            "slow inbound peers must never consume more than half of global_bulk_write_sem; remaining = {}",
            node_a.inner.global_bulk_write_sem.available_permits()
        );

        // Connect 1 honest outbound peer and 1 honest inbound peer (both held open without
        // draining so frames remain queued in their buffers).
        let out_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let out_addr = out_listener.local_addr().unwrap();
        let (out_drop_tx, out_drop_rx) = tokio::sync::oneshot::channel::<()>();
        let out_task = tokio::spawn(async move {
            let (mut s, remote) = out_listener.accept().await.unwrap();
            let local = s.local_addr().unwrap();
            let mut hs = HandshakeConfig::new(pk_honest_out, sk_honest_out);
            hs.txrr2_enabled = false;
            let _ = crate::handshake::perform_inbound_handshake(&mut s, local, remote, &hs)
                .await
                .unwrap();
            let _ = out_drop_rx.await;
            drop(s);
        });
        let honest_out_id = node_a.connect(out_addr).await.unwrap();

        let (in_drop_tx, in_drop_rx) = tokio::sync::oneshot::channel::<()>();
        let in_task = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr_a).await.unwrap();
            let local = s.local_addr().unwrap();
            let remote = s.peer_addr().unwrap();
            let mut hs = HandshakeConfig::new(pk_honest_in, sk_honest_in);
            hs.txrr2_enabled = false;
            let _ = perform_outbound_handshake(&mut s, local, remote, &hs)
                .await
                .unwrap();
            let _ = in_drop_rx.await;
            drop(s);
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while node_a.peer_count().await < 7 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let honest_in_id = node_a
            .peers()
            .await
            .into_iter()
            .find(|p| p.public_key == pk_honest_in)
            .expect("honest inbound peer should be connected")
            .id;

        // Both a >256 KiB burst (300 KiB) and a 512 KiB transaction must succeed to BOTH
        // the honest outbound peer and the honest inbound peer without WriteQueueFull.
        for &(label, pid) in &[
            ("honest outbound", honest_out_id),
            ("honest inbound", honest_in_id),
        ] {
            let burst_tx = PeerMessage::Transaction(TMTransaction {
                raw_transaction: vec![0xA1u8; 300 * 1024],
                status: crate::messages::TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            });
            node_a
                .send_to(pid, &burst_tx)
                .await
                .unwrap_or_else(|e| panic!(">256 KiB burst to {label} peer failed: {e}"));

            let large_tx = PeerMessage::Transaction(TMTransaction {
                raw_transaction: vec![0xB2u8; 512 * 1024],
                status: crate::messages::TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            });
            node_a
                .send_to(pid, &large_tx)
                .await
                .unwrap_or_else(|e| panic!("512 KiB tx to {label} peer failed: {e}"));
        }

        for tx in slow_drops {
            let _ = tx.send(());
        }
        let _ = out_drop_tx.send(());
        let _ = in_drop_tx.send(());
        node_a.shutdown().await;
        for t in slow_tasks {
            let _ = t.await;
        }
        let _ = out_task.await;
        let _ = in_task.await;
    }

    #[tokio::test]
    async fn txrr2_disabled_skips_recent_tx_cache_allocation_and_population() {
        let (pk_dis, sk_dis) = Seed::from_passphrase("txrr2-disabled-cache-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_peer1, sk_peer1) = Seed::from_passphrase("txrr2-disabled-cache-p1")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        // 1. txrr2_enabled = false with high-TPS max_tx_admit_per_sec: cache must be None,
        //    yet full transactions are still relayed to connected peers.
        let mut cfg_dis = OverlayConfig::new(pk_dis, sk_dis, "127.0.0.1:0".parse().unwrap());
        cfg_dis.txrr2_enabled = false;
        cfg_dis.max_tx_admit_per_sec = 16_384;
        cfg_dis.tx_batch_linger = Duration::from_millis(2);
        let (node_dis, _rx_dis) = OverlayManager::start(cfg_dis).await.unwrap();
        assert!(
            node_dis.inner.recent_tx_cache.is_none(),
            "RecentTxCache must not be allocated when txrr2_enabled is false"
        );

        let mut cfg_p1 = OverlayConfig::new(pk_peer1, sk_peer1, "127.0.0.1:0".parse().unwrap());
        cfg_p1.txrr2_enabled = false;
        let (peer1, mut rx_p1) = OverlayManager::start(cfg_p1).await.unwrap();
        let _pid1 = node_dis.connect(peer1.local_addr()).await.unwrap();

        let tx1 = TMTransaction {
            raw_transaction: vec![0x11u8; 256],
            status: crate::messages::TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        let tx2 = TMTransaction {
            raw_transaction: vec![0x22u8; 256],
            status: crate::messages::TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        assert_eq!(node_dis.relay_transaction(None, tx1.clone()).await, 1);
        assert_eq!(node_dis.broadcast_transactions(vec![tx2.clone()]).await, 1);
        assert!(node_dis.inner.recent_tx_cache.is_none());

        let mut received_txs = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while received_txs < 2 && tokio::time::Instant::now() < deadline {
            if let Ok(Some(ev)) =
                tokio::time::timeout(Duration::from_millis(200), rx_p1.recv()).await
            {
                match ev {
                    crate::peer::OverlayEvent::Message {
                        message: PeerMessage::Transaction(_),
                        ..
                    } => received_txs += 1,
                    crate::peer::OverlayEvent::Message {
                        message: PeerMessage::Transactions(batch),
                        ..
                    } => received_txs += batch.transactions.len(),
                    _ => {}
                }
            }
        }
        assert_eq!(
            received_txs, 2,
            "peer must receive both full transactions when txrr2_enabled is false"
        );
        node_dis.shutdown().await;
        peer1.shutdown().await;

        // 2. txrr2_enabled = true (Mainnet / txrr2 path): cache must be allocated and populated.
        let (pk_en, sk_en) = Seed::from_passphrase("txrr2-enabled-cache-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut cfg_en = OverlayConfig::new(pk_en, sk_en, "127.0.0.1:0".parse().unwrap());
        cfg_en.txrr2_enabled = true;
        let (node_en, _rx_en) = OverlayManager::start(cfg_en).await.unwrap();
        let cache = node_en
            .inner
            .recent_tx_cache
            .as_ref()
            .expect("RecentTxCache must be allocated when txrr2_enabled is true");
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.total_bytes(), 0);

        let _ = node_en.relay_transaction(None, tx1).await;
        let _ = node_en.broadcast_transactions(vec![tx2]).await;
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.total_bytes(), 512);
        node_en.shutdown().await;
    }

    #[tokio::test]
    async fn txrr2_relay_prioritizes_outbound_and_falls_back_on_write_queue_full() {
        // 1. Unit-check select_txrr2_relay_peers ordering: 2 low-RTT inbound peers must not
        //    displace 4 higher-RTT outbound peers from the primary outbound slots.
        let mut ordered = vec![
            (
                PeerId(1),
                PeerDirection::Inbound,
                Some(Duration::from_millis(1)),
                "in-1",
            ),
            (
                PeerId(2),
                PeerDirection::Inbound,
                Some(Duration::from_millis(2)),
                "in-2",
            ),
            (
                PeerId(3),
                PeerDirection::Outbound,
                Some(Duration::from_millis(50)),
                "out-1",
            ),
            (
                PeerId(4),
                PeerDirection::Outbound,
                Some(Duration::from_millis(60)),
                "out-2",
            ),
            (
                PeerId(5),
                PeerDirection::Outbound,
                Some(Duration::from_millis(70)),
                "out-3",
            ),
            (
                PeerId(6),
                PeerDirection::Outbound,
                Some(Duration::from_millis(80)),
                "out-4",
            ),
        ];
        select_txrr2_relay_peers(&mut ordered, TXRR2_EAGER_PUSH_K, 0);
        let primary_out = ordered[..TXRR2_EAGER_PUSH_K]
            .iter()
            .filter(|(_, d, _, _)| *d == PeerDirection::Outbound)
            .count();
        let primary_in = ordered[..TXRR2_EAGER_PUSH_K]
            .iter()
            .filter(|(_, d, _, _)| *d == PeerDirection::Inbound)
            .count();
        assert_eq!(
            primary_out, 3,
            "3 of 4 eager slots must go to outbound peers"
        );
        assert_eq!(
            primary_in, 1,
            "1 of 4 eager slots is reserved for rotating inbound"
        );
        assert_eq!(
            ordered[0].0,
            PeerId(3),
            "lowest-RTT outbound peer must be first"
        );
        assert_eq!(
            ordered[TXRR2_EAGER_PUSH_K].1,
            PeerDirection::Outbound,
            "remaining outbound peer must precede remaining inbound peer as fallback"
        );

        // 2. End-to-end relay_transaction_outcome + broadcast_transactions with 2 low-RTT
        //    inbound txrr2 peers (one with a saturated bulk write queue) and 4 higher-RTT
        //    outbound txrr2 peers.
        let (pk_a, sk_a) = Seed::from_passphrase("txrr2-order-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.txrr2_enabled = true;
        cfg_a.tx_batch_linger = Duration::from_millis(5);
        let (node_a, _rx_a) = OverlayManager::start(cfg_a).await.unwrap();
        let addr_a = node_a.local_addr();

        let mut out_nodes = Vec::new();
        let mut out_rxs = Vec::new();
        let mut out_ids = Vec::new();
        for i in 0..4u8 {
            let (pk, sk) = Seed::from_passphrase(&format!("txrr2-order-out-{i}"))
                .derive_node_keypair(KeyType::Secp256k1)
                .unwrap();
            let mut cfg = OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap());
            cfg.txrr2_enabled = true;
            let (node, rx) = OverlayManager::start(cfg).await.unwrap();
            let pid = node_a.connect(node.local_addr()).await.unwrap();
            out_nodes.push(node);
            out_rxs.push(rx);
            out_ids.push(pid);
        }

        let mut in_nodes = Vec::new();
        let mut in_rxs = Vec::new();
        for i in 0..2u8 {
            let (pk, sk) = Seed::from_passphrase(&format!("txrr2-order-in-{i}"))
                .derive_node_keypair(KeyType::Secp256k1)
                .unwrap();
            let mut cfg = OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap());
            cfg.txrr2_enabled = true;
            let (node, rx) = OverlayManager::start(cfg).await.unwrap();
            let _ = node.connect(addr_a).await.unwrap();
            in_nodes.push(node);
            in_rxs.push(rx);
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while node_a.peer_count().await < 6 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(node_a.peer_count().await, 6);

        // Assign low RTT (1-2ms) to inbound peers, higher RTT (50-80ms) to outbound peers,
        // and saturate BOTH inbound peers' bulk write queues (so whichever inbound peer is
        // selected for the reserved slot hits WriteQueueFull and falls back to short-ID
        // announcement while promoting the 4th outbound peer into the eager_k=4 quota!).
        let mut held_permits = Vec::new();
        {
            let tbl = node_a.inner.table.read().unwrap();
            for (idx, pid) in out_ids.iter().enumerate() {
                let h = tbl.by_id.get(pid).unwrap();
                h.set_latency_for_test(Some(Duration::from_millis(50 + idx as u64 * 10)));
            }
            let mut in_idx = 0u64;
            for (pid, h) in &tbl.by_id {
                if !out_ids.contains(pid) {
                    h.set_latency_for_test(Some(Duration::from_millis(1 + in_idx)));
                    if let Some(p) = h.saturate_peer_byte_budget_for_test() {
                        held_permits.push(p);
                    }
                    in_idx += 1;
                }
            }
        }

        let tx1 = TMTransaction {
            raw_transaction: vec![0x31u8; 256],
            status: crate::messages::TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        let outcome = node_a.relay_transaction_outcome(None, tx1).await;
        assert_eq!(
            outcome.sent, TXRR2_EAGER_PUSH_K,
            "eager full-tx fanout must still reach eager_k=4 via outbound fallback"
        );
        assert_eq!(
            outcome.announced, 2,
            "congested inbound peers must fall back to compact TMHaveShortTxs announcements"
        );

        let tx2 = TMTransaction {
            raw_transaction: vec![0x32u8; 256],
            status: crate::messages::TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        let batch_sent = node_a.broadcast_transactions(vec![tx2]).await;
        assert_eq!(
            batch_sent, TXRR2_EAGER_PUSH_K,
            "broadcast_transactions must also reach eager_k=4 via outbound fallback"
        );

        drop(held_permits);
        node_a.shutdown().await;
        for n in out_nodes {
            n.shutdown().await;
        }
        for n in in_nodes {
            n.shutdown().await;
        }
    }

    #[tokio::test]
    async fn mainnet_slow_inbound_peers_cannot_exhaust_global_bulk_write_pool() {
        let (pk_a, sk_a) = Seed::from_passphrase("mainnet-inbound-cap-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_out, sk_out) = Seed::from_passphrase("mainnet-inbound-cap-out")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        // Mainnet mode (`subsecond_bulk_isolation = false`), scaled down to 8 MiB global /
        // 2 MiB per-peer so the test finishes in milliseconds while preserving Mainnet's
        // exact 256 KiB per-peer reserve and 50% inbound cap ratio.
        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.txrr2_enabled = false;
        cfg_a.tx_relay_fanout = 0;
        cfg_a.subsecond_bulk_isolation = false;
        cfg_a.write_queue_max_bytes = 2 * 1024 * 1024;
        cfg_a.global_write_queue_max_bytes = 8 * 1024 * 1024;
        let (node_a, _rx_a) = OverlayManager::start(cfg_a).await.unwrap();
        let addr_a = node_a.local_addr();

        // Connect 3 slow/non-reading inbound peers.
        let mut slow_drops = Vec::new();
        let mut slow_tasks = Vec::new();
        for i in 0..3u8 {
            let (pk, sk) = Seed::from_passphrase(&format!("mainnet-slow-in-{i}"))
                .derive_node_keypair(KeyType::Secp256k1)
                .unwrap();
            let (drop_tx, drop_rx) = tokio::sync::oneshot::channel::<()>();
            let task = tokio::spawn(async move {
                let mut s = TcpStream::connect(addr_a).await.unwrap();
                let local = s.local_addr().unwrap();
                let remote = s.peer_addr().unwrap();
                let mut hs = HandshakeConfig::new(pk, sk);
                hs.txrr2_enabled = false;
                let _ = perform_outbound_handshake(&mut s, local, remote, &hs)
                    .await
                    .unwrap();
                let _ = drop_rx.await;
                drop(s);
            });
            slow_drops.push(drop_tx);
            slow_tasks.push(task);
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while node_a.peer_count().await < 3 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(node_a.peer_count().await, 3);

        // Verify Mainnet's exact 256 KiB per-peer reserve is unchanged.
        {
            let tbl = node_a.inner.table.read().unwrap();
            for handle in tbl.by_id.values() {
                assert_eq!(
                    handle.peer_reserve_available_for_test(),
                    crate::peer::DEFAULT_PEER_RESERVED_WRITE_QUEUE_BYTES,
                    "Mainnet per-peer reserve must remain exactly 256 KiB"
                );
            }
        }

        // Flood transactions until the 3 slow inbound peers saturate the 50% inbound cap (4 MiB).
        for i in 0..128u32 {
            let mut raw = vec![0x42u8; 256 * 1024];
            raw[..4].copy_from_slice(&i.to_le_bytes());
            let tx = TMTransaction {
                raw_transaction: raw,
                status: crate::messages::TransactionStatus::TsNew,
                receive_timestamp: None,
                deferred: None,
            };
            let _ = node_a.relay_transaction(None, tx).await;
            if node_a.inner.inbound_bulk_write_sem.available_permits() < 512 * 1024 {
                break;
            }
        }
        assert!(
            node_a.inner.inbound_bulk_write_sem.available_permits() < 512 * 1024,
            "slow inbound peers should saturate the 50% Mainnet inbound bulk cap"
        );
        assert!(
            node_a.inner.global_bulk_write_sem.available_permits() >= 4 * 1024 * 1024,
            "Mainnet slow inbound peers must never consume more than 50% of global_bulk_write_sem; remaining = {}",
            node_a.inner.global_bulk_write_sem.available_permits()
        );

        // Connect an honest outbound peer and verify a 1 MiB (>256 KiB reserve) frame succeeds.
        let out_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let out_addr = out_listener.local_addr().unwrap();
        let (out_drop_tx, out_drop_rx) = tokio::sync::oneshot::channel::<()>();
        let out_task = tokio::spawn(async move {
            let (mut s, remote) = out_listener.accept().await.unwrap();
            let local = s.local_addr().unwrap();
            let mut hs = HandshakeConfig::new(pk_out, sk_out);
            hs.txrr2_enabled = false;
            let _ = crate::handshake::perform_inbound_handshake(&mut s, local, remote, &hs)
                .await
                .unwrap();
            let _ = out_drop_rx.await;
            drop(s);
        });
        let honest_out_id = node_a.connect(out_addr).await.unwrap();

        let large_tx = PeerMessage::Transaction(TMTransaction {
            raw_transaction: vec![0x77u8; 512 * 1024],
            status: crate::messages::TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        });
        node_a
            .send_to(honest_out_id, &large_tx)
            .await
            .expect("512 KiB frame (>256 KiB reserve) to honest Mainnet outbound peer must succeed despite saturated inbound pool");

        for tx in slow_drops {
            let _ = tx.send(());
        }
        let _ = out_drop_tx.send(());
        node_a.shutdown().await;
        for t in slow_tasks {
            let _ = t.await;
        }
        let _ = out_task.await;
    }

    #[tokio::test]
    async fn unmark_tx_seen_clears_txrr2_known_short_ids_and_recent_cache() {
        let (pk_a, sk_a) = Seed::from_passphrase("txrr2-unmark-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_b, sk_b) = Seed::from_passphrase("txrr2-unmark-b")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.txrr2_enabled = true;
        let (node_a, _rx_a) = OverlayManager::start(cfg_a).await.unwrap();

        let mut cfg_b = OverlayConfig::new(pk_b, sk_b, "127.0.0.1:0".parse().unwrap());
        cfg_b.txrr2_enabled = true;
        let (node_b, mut rx_b) = OverlayManager::start(cfg_b).await.unwrap();

        let pid_a_to_b = node_a.connect(node_b.local_addr()).await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while node_b.peer_count().await < 1 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Drain PeerConnected on node_b.
        let _ = tokio::time::timeout(Duration::from_secs(1), rx_b.recv()).await;

        let tx = TMTransaction {
            raw_transaction: vec![0x5Au8; 192],
            status: crate::messages::TransactionStatus::TsNew,
            receive_timestamp: None,
            deferred: None,
        };
        let tx_hash = tx.transaction_id();

        // Node B relays tx -> populates B's tx_dedup, recent_tx_cache, and peer known_short_ids.
        let _ = node_b.relay_transaction(None, tx.clone()).await;
        let cache_b = node_b.inner.recent_tx_cache.as_ref().unwrap();
        assert!(cache_b.get(&tx_hash).is_some());

        // Node B later sheds/expires tx and calls unmark_tx_seen.
        node_b.unmark_tx_seen(tx_hash.0);
        assert!(
            cache_b.get(&tx_hash).is_none(),
            "unmark_tx_seen must evict tx from RecentTxCache"
        );
        assert!(
            !cache_b.recent_hashes().contains(&tx_hash),
            "evicted tx must not be seeded to newly connected peers"
        );

        // Node A caches tx and announces it to Node B via TMHaveShortTxs.
        let cache_a = node_a.inner.recent_tx_cache.as_ref().unwrap();
        record_tx_for_txrr2(cache_a, &node_a.inner.table, tx_hash, &tx.raw_transaction);
        {
            let tbl = node_a.inner.table.read().unwrap();
            let handle = tbl.by_id.get(&pid_a_to_b).unwrap();
            assert!(handle.enqueue_short_tx(tx_hash));
        }

        // Node B must NOT suppress the short ID; it must pull via TMGetShortTxs and deliver tx.
        let mut delivered = false;
        let pull_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < pull_deadline {
            if let Ok(Some(ev)) =
                tokio::time::timeout(Duration::from_millis(200), rx_b.recv()).await
            {
                match ev {
                    crate::peer::OverlayEvent::Message {
                        message: PeerMessage::Transaction(got),
                        ..
                    } if got.transaction_id() == tx_hash => {
                        delivered = true;
                        break;
                    }
                    crate::peer::OverlayEvent::Message {
                        message: PeerMessage::Transactions(batch),
                        ..
                    } if batch
                        .transactions
                        .iter()
                        .any(|t| t.transaction_id() == tx_hash) =>
                    {
                        delivered = true;
                        break;
                    }
                    _ => {}
                }
            }
        }
        assert!(
            delivered,
            "node B must pull and deliver unmarked tx when re-announced via TMHaveShortTxs"
        );

        node_a.shutdown().await;
        node_b.shutdown().await;
    }

    #[test]
    fn is_public_crawl_ip_filters_private_and_special_ranges() {
        assert!(is_public_crawl_ip("5.75.134.50".parse().unwrap()));
        assert!(is_public_crawl_ip("2606:4700:4700::1111".parse().unwrap()));
        assert!(is_public_crawl_ip("::ffff:5.75.134.50".parse().unwrap()));

        for private in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "192.0.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "2001:db8::1",
            "2001::1",
            "2002:0a00:0001::1",
            "64:ff9b::a00:1",
            "64:ff9b:1::1",
            "fec0::1",
            "ff02::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(
                !is_public_crawl_ip(private.parse().unwrap()),
                "{private} must not be treated as public crawl IP"
            );
        }
    }

    #[test]
    fn crawl_rate_limiter_enforces_per_ip_and_global_caps_deterministically() {
        let mut limiter = CrawlRateLimiter::new();
        let t0 = Instant::now();
        let ip1: IpAddr = "5.75.134.50".parse().unwrap();
        let ip2: IpAddr = "2001:4860:4860::1".parse().unwrap();
        let ip2_same_48: IpAddr = "2001:4860:4860:ffff::2".parse().unwrap();

        for _ in 0..CRAWL_PER_IP_MAX_PER_SEC {
            assert!(limiter.allow(ip1, t0));
        }
        assert!(!limiter.allow(ip1, t0), "per-IP cap must reject excess");

        // IPv6 /48 bucketing shares per-IP quota.
        for _ in 0..CRAWL_PER_IP_MAX_PER_SEC {
            assert!(limiter.allow(ip2, t0));
        }
        assert!(
            !limiter.allow(ip2_same_48, t0),
            "same IPv6 /48 must share per-IP crawl budget"
        );

        // Window rollover resets counts.
        let t1 = t0 + Duration::from_secs(1);
        assert!(limiter.allow(ip1, t1));
        for _ in 1..CRAWL_GLOBAL_MAX_PER_SEC {
            assert!(limiter.allow("127.0.0.1".parse().unwrap(), t1));
        }
        assert!(
            !limiter.allow("127.0.0.1".parse().unwrap(), t1),
            "global cap must reject excess"
        );
    }

    async fn fetch_crawl_over_tls(addr: SocketAddr) -> String {
        use tokio::io::AsyncReadExt;
        let tcp = TcpStream::connect(addr).await.unwrap();
        let tls = TlsMaterial::generate_ephemeral().unwrap();
        let (mut stream, _) = connect_tls(&tls.context, tcp).await.unwrap();
        stream
            .write_all(b"GET /crawl HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        String::from_utf8(buf).unwrap()
    }

    #[tokio::test]
    async fn crawl_endpoint_serves_rippled_json_over_tls_and_respects_peer_private() {
        let (pk_a, sk_a) = Seed::from_passphrase("crawl-node-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_b, sk_b) = Seed::from_passphrase("crawl-node-b")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.transport_mode = TransportMode::Tls;
        cfg_a.server_domain = Some("hub.challenger.sh".to_owned());
        cfg_a.max_peers = 4;
        let (node_a, _rx_a) = OverlayManager::start(cfg_a).await.unwrap();
        node_a.update_crawl_info(CrawlServerInfo {
            build_version: "challenger/0.1.0".to_owned(),
            complete_ledgers: "100-200".to_owned(),
            server_domain: Some("hub.challenger.sh".to_owned()),
            server_state: "full".to_owned(),
            validated_seq: Some(200),
            validated_hash: Some("AA".repeat(32)),
            validated_close_time: Some(851_689_000),
            unl_sites: vec!["https://vl.ripple.com".to_owned()],
        });

        let mut cfg_b = OverlayConfig::new(pk_b, sk_b, "127.0.0.1:0".parse().unwrap());
        cfg_b.transport_mode = TransportMode::Tls;
        let (node_b, _rx_b) = OverlayManager::start(cfg_b).await.unwrap();

        // Connect a normal peer over TLS first to ensure /crawl does not break handshakes.
        node_b.connect(node_a.local_addr()).await.unwrap();
        assert_eq!(node_a.peer_count().await, 1);

        let raw = fetch_crawl_over_tls(node_a.local_addr()).await;
        assert!(raw.starts_with("HTTP/1.1 200 OK\r\n"), "got: {raw}");
        let body = raw.split_once("\r\n\r\n").unwrap().1;
        let json: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(json["version"], 2);
        assert_eq!(json["server"]["server_domain"], "hub.challenger.sh");
        assert_eq!(json["server"]["server_state"], "full");
        assert_eq!(json["server"]["complete_ledgers"], "100-200");
        assert_eq!(json["server"]["peers"], 1);
        assert_eq!(json["server"]["pubkey_node"], pk_a.to_base58());
        assert_eq!(json["server"]["validated_ledger"]["seq"], 200);
        assert_eq!(
            json["server"]["validated_ledger"]["close_time"],
            851_689_000
        );
        assert_eq!(
            json["unl"]["validator_sites"][0]["uri"],
            "https://vl.ripple.com"
        );
        assert_eq!(
            sanitize_crawl_url("https://user:secret@vl.example.com/list?token=abc#frag").as_deref(),
            Some("https://vl.example.com/list")
        );

        // Verify per-peer complete_ledgers updates and resets on invalid ranges.
        {
            let tbl = node_a.inner.table.read().unwrap();
            let handle = tbl.by_id.values().next().unwrap();
            handle.set_complete_ledgers(100, 200);
            assert_eq!(handle.complete_ledgers(), Some((100, 200)));
            handle.set_complete_ledgers(200, 100);
            assert_eq!(handle.complete_ledgers(), None);
        }
        let active = json["overlay"]["active"].as_array().unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0]["public_key"], encode_base64(pk_b.as_bytes()));
        assert_eq!(active[0]["type"], "in");
        // Loopback peer IP must never be leaked in /crawl.
        assert!(active[0].get("ip").is_none());
        // /crawl must not consume peer slots.
        assert_eq!(node_a.peer_count().await, 1);

        // Now test peer_private == true returns 403 Forbidden.
        let (pk_p, sk_p) = Seed::from_passphrase("crawl-node-private")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut cfg_p = OverlayConfig::new(pk_p, sk_p, "127.0.0.1:0".parse().unwrap());
        cfg_p.transport_mode = TransportMode::Tls;
        cfg_p.peer_private = true;
        let (node_p, _rx_p) = OverlayManager::start(cfg_p).await.unwrap();
        let raw_priv = fetch_crawl_over_tls(node_p.local_addr()).await;
        assert!(
            raw_priv.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "got: {raw_priv}"
        );

        node_p.shutdown().await;
        node_b.shutdown().await;
        node_a.shutdown().await;
    }

    #[tokio::test]
    async fn crawl_endpoint_serves_when_slots_full_and_rate_limits() {
        let (pk_a, sk_a) = Seed::from_passphrase("crawl-full-a")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_b, sk_b) = Seed::from_passphrase("crawl-full-b")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.transport_mode = TransportMode::Tls;
        cfg_a.max_peers = 1;
        let (node_a, _rx_a) = OverlayManager::start(cfg_a).await.unwrap();

        let mut cfg_b = OverlayConfig::new(pk_b, sk_b, "127.0.0.1:0".parse().unwrap());
        cfg_b.transport_mode = TransportMode::Tls;
        let (node_b, _rx_b) = OverlayManager::start(cfg_b).await.unwrap();

        node_b.connect(node_a.local_addr()).await.unwrap();
        assert_eq!(node_a.peer_count().await, 1);

        // Even with 1/1 slots full, GET /crawl must still return 200 OK.
        let raw = fetch_crawl_over_tls(node_a.local_addr()).await;
        assert!(raw.starts_with("HTTP/1.1 200 OK\r\n"), "got: {raw}");

        // Disabled `[crawl] 0` must return 403 Forbidden even when peer_private == false.
        let (pk_c, sk_c) = Seed::from_passphrase("crawl-disabled")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut cfg_c = OverlayConfig::new(pk_c, sk_c, "127.0.0.1:0".parse().unwrap());
        cfg_c.transport_mode = TransportMode::Tls;
        cfg_c.crawl_enabled = false;
        let (node_c, _rx_c) = OverlayManager::start(cfg_c).await.unwrap();
        let raw_dis = fetch_crawl_over_tls(node_c.local_addr()).await;
        assert!(
            raw_dis.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "got: {raw_dis}"
        );

        node_c.shutdown().await;
        node_b.shutdown().await;
        node_a.shutdown().await;
    }
}
