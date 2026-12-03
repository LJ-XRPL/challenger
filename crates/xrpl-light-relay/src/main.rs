//! Stateless, untrusted XRPL peer-to-WebSocket relay for Challenger Light.
//!
//! Connects outbound to public XRPL hubs over `XRPL/2.3` TLS using [`xrpl_overlay::OverlayManager`],
//! fans out raw `TMValidation`, `TMManifest`, and `LedgerHeader` bytes over `/ws`, proxies
//! `TMProofPathRequest` / `TMProofPathResponse` Merkle proof lookups on demand, serves the
//! raw signed UNL JSON at `/unl` (so mobile browsers avoid CORS while still verifying the
//! publisher's signature locally in WASM), and optionally serves the static Challenger Light PWA.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::net::lookup_host;
use tokio::sync::{broadcast, oneshot, Mutex, RwLock, Semaphore};
use tracing::{debug, info, warn};
use xrpl_codec::{deserialize_with_options, sf};
use xrpl_crypto::{Hash256, KeyType, NodePrivateKey, SecretKey};
use xrpl_overlay::{
    OverlayConfig, OverlayEvent, OverlayHandle, OverlayManager, PeerId, PeerMessage, TMGetLedger,
    TMLedgerData, TMLedgerInfoType, TMLedgerMapType, TMLedgerType, TMProofPathResponse,
    TMTransaction, TransactionStatus, TransportMode,
};
use xrpl_shamap::{
    DecodedNode, LedgerHeader, SHAMapNodeID, LEDGER_HEADER_HASHED_LEN, LEDGER_HEADER_RAW_LEN,
};

const MAINNET_UNL_URL: &str = "https://vl.ripple.com";
const MAINNET_PUBLISHER_KEY: &str =
    "ED2677ABFFD1B33AC6FBC3062B71F1E8397C1505E1C42C64D11AD1B28FF73F4734";
const MAINNET_PEERS: &[&str] = &["r.ripple.com:51235", "s1.ripple.com:51235"];

const TESTNET_UNL_URL: &str = "https://vl.altnet.rippletest.net";
const TESTNET_PUBLISHER_KEY: &str =
    "ED264807102805220DA0F312E71FC2C69E1552C9C5790F6C25E3729DEB573D5860";
const TESTNET_PEERS: &[&str] = &["s.altnet.rippletest.net:51235"];

const DEVNET_UNL_URL: &str = "https://vl.devnet.rippletest.net";
const DEVNET_PUBLISHER_KEY: &str =
    "EDBB54B0D9AEE071BB37784AF5A9E7CC49AC7A0EFCE868C54532BCB966B9CFC13B";
const DEVNET_PEERS: &[&str] = &["s.devnet.rippletest.net:51235"];

const PROOF_TIMEOUT: Duration = Duration::from_secs(10);
const PROOF_FIRST_TRY_TIMEOUT: Duration = Duration::from_secs(3);
const PROOF_CACHE_TTL: Duration = Duration::from_secs(30);
const PROOF_CACHE_CAPACITY: usize = 4096;
const DISCOVERED_PEERS_CAPACITY: usize = 64;
const MAX_UNL_BYTES: usize = 2 * 1024 * 1024;
const UNL_REFRESH_INTERVAL: Duration = Duration::from_secs(300);
const DEDUP_CAPACITY: usize = 8192;
const RECENT_HEADERS_CAPACITY: usize = 32;

const BIN_TAG_VALIDATION: u8 = 0x01;
const BIN_TAG_MANIFEST: u8 = 0x02;
const BIN_TAG_LEDGER_HEADER: u8 = 0x03;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Network {
    Mainnet,
    Testnet,
    Devnet,
}

impl Network {
    fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "mainnet" | "main" => Ok(Self::Mainnet),
            "testnet" | "test" | "altnet" => Ok(Self::Testnet),
            "devnet" | "dev" => Ok(Self::Devnet),
            other => Err(format!(
                "unknown --network '{other}' (expected mainnet, testnet, or devnet)"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Devnet => "devnet",
        }
    }

    fn network_id(self) -> Option<u32> {
        match self {
            Self::Mainnet => None,
            Self::Testnet => Some(1),
            Self::Devnet => Some(2),
        }
    }

    fn default_peers(self) -> &'static [&'static str] {
        match self {
            Self::Mainnet => MAINNET_PEERS,
            Self::Testnet => TESTNET_PEERS,
            Self::Devnet => DEVNET_PEERS,
        }
    }

    fn default_unl_url(self) -> &'static str {
        match self {
            Self::Mainnet => MAINNET_UNL_URL,
            Self::Testnet => TESTNET_UNL_URL,
            Self::Devnet => DEVNET_UNL_URL,
        }
    }

    fn publisher_key(self) -> &'static str {
        match self {
            Self::Mainnet => MAINNET_PUBLISHER_KEY,
            Self::Testnet => TESTNET_PUBLISHER_KEY,
            Self::Devnet => DEVNET_PUBLISHER_KEY,
        }
    }
}

#[derive(Debug, Clone)]
struct CliConfig {
    listen: SocketAddr,
    network: Network,
    peers: Vec<String>,
    unl_url: String,
    publisher_key: String,
    static_dir: Option<PathBuf>,
    max_clients: usize,
    max_clients_per_ip: usize,
    max_connects_per_min: usize,
    max_proofs_per_min: usize,
    max_global_proofs_per_min: usize,
    max_inflight_proofs: usize,
    max_peers: usize,
    allowed_origins: Vec<String>,
}

fn parse_args() -> Result<CliConfig, String> {
    let mut listen: SocketAddr = "0.0.0.0:8080".parse().expect("valid default socket addr");
    let mut network = Network::Testnet;
    let mut peers: Vec<String> = Vec::new();
    let mut unl_url: Option<String> = None;
    let mut publisher_key: Option<String> = None;
    let mut static_dir: Option<PathBuf> = None;
    let mut max_clients: usize = 4096;
    let mut max_clients_per_ip: usize = 8;
    let mut max_connects_per_min: usize = 30;
    let mut max_proofs_per_min: usize = 60;
    let mut max_global_proofs_per_min: usize = 1200;
    let mut max_inflight_proofs: usize = 64;
    let mut max_peers: usize = 6;
    let mut allowed_origins: Vec<String> = Vec::new();

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            "--listen" => {
                let v = args.next().ok_or("--listen requires host:port")?;
                listen = v
                    .parse()
                    .map_err(|e| format!("invalid --listen '{v}': {e}"))?;
            }
            "--network" => {
                let v = args.next().ok_or("--network requires a value")?;
                network = Network::parse(&v)?;
            }
            "--peer" => {
                let v = args.next().ok_or("--peer requires host:port")?;
                peers.push(v);
            }
            "--unl-url" => {
                unl_url = Some(args.next().ok_or("--unl-url requires a URL")?);
            }
            "--publisher-key" => {
                publisher_key = Some(args.next().ok_or("--publisher-key requires a hex key")?);
            }
            "--static-dir" => {
                let v = args.next().ok_or("--static-dir requires a directory")?;
                static_dir = Some(PathBuf::from(v));
            }
            "--max-clients" => {
                let v = args.next().ok_or("--max-clients requires a number")?;
                max_clients = v
                    .parse()
                    .map_err(|e| format!("invalid --max-clients '{v}': {e}"))?;
            }
            "--max-clients-per-ip" => {
                let v = args
                    .next()
                    .ok_or("--max-clients-per-ip requires a number")?;
                max_clients_per_ip = v
                    .parse()
                    .map_err(|e| format!("invalid --max-clients-per-ip '{v}': {e}"))?;
            }
            "--max-connects-per-min" => {
                let v = args
                    .next()
                    .ok_or("--max-connects-per-min requires a number")?;
                max_connects_per_min = v
                    .parse()
                    .map_err(|e| format!("invalid --max-connects-per-min '{v}': {e}"))?;
            }
            "--max-proofs-per-min" => {
                let v = args
                    .next()
                    .ok_or("--max-proofs-per-min requires a number")?;
                max_proofs_per_min = v
                    .parse()
                    .map_err(|e| format!("invalid --max-proofs-per-min '{v}': {e}"))?;
            }
            "--max-global-proofs-per-min" => {
                let v = args
                    .next()
                    .ok_or("--max-global-proofs-per-min requires a number")?;
                max_global_proofs_per_min = v
                    .parse()
                    .map_err(|e| format!("invalid --max-global-proofs-per-min '{v}': {e}"))?;
            }
            "--max-inflight-proofs" => {
                let v = args
                    .next()
                    .ok_or("--max-inflight-proofs requires a number")?;
                max_inflight_proofs = v
                    .parse()
                    .map_err(|e| format!("invalid --max-inflight-proofs '{v}': {e}"))?;
            }
            "--max-peers" => {
                let v = args.next().ok_or("--max-peers requires a number")?;
                max_peers = v
                    .parse()
                    .map_err(|e| format!("invalid --max-peers '{v}': {e}"))?;
            }
            "--allowed-origin" => {
                let v = args.next().ok_or("--allowed-origin requires an origin URL")?;
                allowed_origins.push(v.trim_end_matches('/').to_ascii_lowercase());
            }
            other => return Err(format!("unknown flag: {other} (try --help)")),
        }
    }

    if peers.is_empty() {
        peers = network
            .default_peers()
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
    }

    Ok(CliConfig {
        listen,
        network,
        peers,
        unl_url: unl_url.unwrap_or_else(|| network.default_unl_url().to_owned()),
        publisher_key: publisher_key.unwrap_or_else(|| network.publisher_key().to_owned()),
        static_dir,
        max_clients,
        max_clients_per_ip,
        max_connects_per_min,
        max_proofs_per_min,
        max_global_proofs_per_min,
        max_inflight_proofs,
        max_peers,
        allowed_origins,
    })
}

fn print_help() {
    println!(
        "\
xrpl-light-relay — stateless XRPL peer-to-WebSocket relay for Challenger Light

USAGE:
  xrpl-light-relay [OPTIONS]

OPTIONS:
  --listen <ADDR>                   HTTP/WS listen address (default: 0.0.0.0:8080)
  --network <NET>                   mainnet | testnet | devnet (default: testnet)
  --peer <HOST:PORT>                XRPL hub to dial (repeatable; overrides network default)
  --unl-url <URL>                   Signed UNL publisher URL (default: network publisher)
  --publisher-key <HEX>             Pinned UNL publisher master key hex
  --static-dir <DIR>                Optional directory of Challenger Light PWA files to serve on /
  --max-clients <N>                 Maximum concurrent WebSocket clients (default: 4096)
  --max-clients-per-ip <N>          Maximum concurrent WebSocket clients per IP (default: 8)
  --max-connects-per-min <N>        Maximum WebSocket upgrades per IP per minute (default: 30)
  --max-proofs-per-min <N>          Per-IP proof request rate limit (default: 60)
  --max-global-proofs-per-min <N>   Global upstream proof budget per minute (default: 1200)
  --max-inflight-proofs <N>         Maximum global concurrent proof/submit tasks (default: 64)
  --max-peers <N>                   Maximum outbound XRPL peer connections (default: 6)
  --allowed-origin <ORIGIN>         Allowlisted browser Origin for /ws (repeatable)
  -h, --help                        Show this help"
    );
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ServerMsg {
    Hello {
        network: String,
        publisher_key: String,
        unl_url: String,
        peers: usize,
        active_clients: usize,
        latest_ledger_seq: Option<u32>,
    },
    Clients {
        active: usize,
    },
    Peers {
        count: usize,
        endpoints: Vec<String>,
    },
    ProofRes {
        id: String,
        ledger_hash: String,
        key: String,
        map_type: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        ledger_header_hex: Option<String>,
        path_hex: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    SubmitRes {
        id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        tx_hash: Option<String>,
        peers_sent: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientMsg {
    ProofReq {
        id: String,
        ledger_hash: String,
        key: String,
        #[serde(default = "default_map_type")]
        map_type: String,
    },
    SubmitTx {
        id: String,
        tx_blob: String,
    },
    Ping,
}

fn default_map_type() -> String {
    "state".to_owned()
}

#[derive(Clone)]
enum BroadcastItem {
    Text(Arc<String>),
    Binary(Arc<Vec<u8>>),
}

fn pack_binary_frame(tag: u8, payload: &[u8]) -> Arc<Vec<u8>> {
    let mut buf = Vec::with_capacity(1 + payload.len());
    buf.push(tag);
    buf.extend_from_slice(payload);
    Arc::new(buf)
}

type ProofKey = (Hash256, Hash256, TMLedgerMapType);
type CachedHeader = (Hash256, u32, Arc<Vec<u8>>);

struct AppState {
    config: CliConfig,
    overlay: OverlayHandle,
    broadcast_tx: broadcast::Sender<BroadcastItem>,
    pending_proofs: Mutex<HashMap<ProofKey, Vec<oneshot::Sender<TMProofPathResponse>>>>,
    cookie_to_proof: Mutex<HashMap<u32, (ProofKey, bool)>>,
    next_cookie: AtomicU64,
    proof_cache: RwLock<HashMap<ProofKey, (Instant, TMProofPathResponse)>>,
    proof_neg_cache: RwLock<HashMap<ProofKey, (Instant, String)>>,
    recent_tx_hashes: Mutex<HashMap<Hash256, Instant>>,
    banned_ips: Mutex<HashMap<IpAddr, Instant>>,
    proof_rr: AtomicUsize,
    discovered_peers: Mutex<VecDeque<SocketAddr>>,
    cached_unl: RwLock<Option<String>>,
    recent_headers: RwLock<VecDeque<CachedHeader>>,
    latest_ledger_seq: AtomicU64,
    active_clients: AtomicUsize,
    clients_per_ip: std::sync::Mutex<HashMap<IpAddr, usize>>,
    validations_relayed: AtomicU64,
    proposals_relayed: AtomicU64,
    proofs_served: AtomicU64,
    proof_cache_hits: AtomicU64,
    proof_coalesced: AtomicU64,
    rejected_connections: AtomicU64,
    rate_limited_requests: AtomicU64,
    rate_limits: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    submit_rate_limits: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    connect_rate_limits: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    global_proof_window: Mutex<VecDeque<Instant>>,
    inflight_upstream: Arc<Semaphore>,
    started_at: Instant,
}

impl AppState {
    async fn check_proof_rate_limit(&self, ip: IpAddr) -> bool {
        if !check_rate_limit(
            &self.rate_limits,
            ip,
            self.config.max_proofs_per_min,
            Duration::from_secs(60),
        )
        .await
        {
            self.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let mut g = self.global_proof_window.lock().await;
        let now = Instant::now();
        let cutoff = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
        while g.front().is_some_and(|&t| t < cutoff) {
            g.pop_front();
        }
        if g.len() >= self.config.max_global_proofs_per_min {
            self.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        g.push_back(now);
        true
    }

    async fn check_submit_rate_limit(&self, ip: IpAddr) -> bool {
        let ok = check_rate_limit(&self.submit_rate_limits, ip, 10, Duration::from_secs(60)).await;
        if !ok {
            self.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    async fn check_connect_rate_limit(&self, ip: IpAddr) -> bool {
        check_rate_limit(
            &self.connect_rate_limits,
            ip,
            self.config.max_connects_per_min,
            Duration::from_secs(60),
        )
        .await
    }

    async fn is_ip_banned(&self, ip: IpAddr) -> bool {
        let mut guard = self.banned_ips.lock().await;
        let now = Instant::now();
        if let Some(&until) = guard.get(&ip) {
            if now < until {
                return true;
            }
            guard.remove(&ip);
        }
        false
    }

    async fn ban_ip(&self, ip: IpAddr, duration: Duration) {
        let mut guard = self.banned_ips.lock().await;
        let now = Instant::now();
        if guard.len() > 8192 {
            guard.retain(|_, &mut until| until > now);
        }
        guard.insert(ip, now + duration);
    }

    async fn get_neg_cached_proof(&self, key: &ProofKey) -> Option<String> {
        let guard = self.proof_neg_cache.read().await;
        let (ts, err) = guard.get(key)?;
        if ts.elapsed() < Duration::from_secs(20) {
            Some(err.clone())
        } else {
            None
        }
    }

    async fn put_neg_cached_proof(&self, key: ProofKey, err: String) {
        let mut guard = self.proof_neg_cache.write().await;
        if guard.len() >= 4096 {
            let now = Instant::now();
            guard.retain(|_, (ts, _)| now.duration_since(*ts) < Duration::from_secs(20));
            if guard.len() >= 4096 {
                guard.clear();
            }
        }
        guard.insert(key, (Instant::now(), err));
    }

    async fn record_tx_if_new(&self, hash: Hash256) -> bool {
        let mut guard = self.recent_tx_hashes.lock().await;
        let now = Instant::now();
        let ttl = Duration::from_secs(60);
        if guard.len() > 4096 {
            guard.retain(|_, ts| now.duration_since(*ts) < ttl);
        }
        if guard.get(&hash).is_some_and(|ts| now.duration_since(*ts) < ttl) {
            return false;
        }
        guard.insert(hash, now);
        true
    }

    async fn record_header(&self, hash: Hash256, seq: u32, frame: Arc<Vec<u8>>) {
        self.latest_ledger_seq
            .fetch_max(u64::from(seq), Ordering::Relaxed);
        let mut guard = self.recent_headers.write().await;
        if guard.iter().any(|(h, _, _)| *h == hash) {
            return;
        }
        if guard.len() >= RECENT_HEADERS_CAPACITY {
            guard.pop_front();
        }
        guard.push_back((hash, seq, frame));
    }

    async fn get_cached_header_raw(&self, hash: &Hash256) -> Option<Vec<u8>> {
        let guard = self.recent_headers.read().await;
        guard
            .iter()
            .find(|(h, _, _)| h == hash)
            .map(|(_, _, frame)| frame[1..].to_vec())
    }

    async fn get_cached_proof(&self, key: &ProofKey) -> Option<TMProofPathResponse> {
        let guard = self.proof_cache.read().await;
        let (ts, resp) = guard.get(key)?;
        if ts.elapsed() <= PROOF_CACHE_TTL {
            Some(resp.clone())
        } else {
            None
        }
    }

    async fn put_cached_proof(&self, key: ProofKey, resp: TMProofPathResponse) {
        let mut guard = self.proof_cache.write().await;
        if guard.len() >= PROOF_CACHE_CAPACITY {
            let now = Instant::now();
            guard.retain(|_, (ts, _)| now.duration_since(*ts) <= PROOF_CACHE_TTL);
            if guard.len() >= PROOF_CACHE_CAPACITY {
                guard.clear();
            }
        }
        guard.insert(key, (Instant::now(), resp));
    }

    async fn add_discovered_peer(&self, addr: SocketAddr) {
        if !is_public_ip(addr.ip()) || addr.port() == 0 {
            return;
        }
        let mut guard = self.discovered_peers.lock().await;
        if guard.contains(&addr) {
            return;
        }
        if guard.len() >= DISCOVERED_PEERS_CAPACITY {
            guard.pop_front();
        }
        guard.push_back(addr);
    }
}

async fn check_rate_limit(
    map: &Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    ip: IpAddr,
    max: usize,
    window: Duration,
) -> bool {
    check_rate_limit_at(&mut *map.lock().await, ip, max, window, Instant::now())
}

fn check_rate_limit_at(
    map: &mut HashMap<IpAddr, VecDeque<Instant>>,
    ip: IpAddr,
    max: usize,
    window: Duration,
    now: Instant,
) -> bool {
    let cutoff = now.checked_sub(window).unwrap_or(now);
    if map.len() > 8192 {
        map.retain(|_, q| {
            while q.front().is_some_and(|&t| t < cutoff) {
                q.pop_front();
            }
            !q.is_empty()
        });
    }
    let bucket = map.entry(ip).or_default();
    while bucket.front().is_some_and(|&t| t < cutoff) {
        bucket.pop_front();
    }
    if bucket.len() >= max {
        return false;
    }
    bucket.push_back(now);
    true
}

fn should_request_header(requested: &mut HashMap<Hash256, Instant>, hash: Hash256) -> bool {
    const COOLDOWN: Duration = Duration::from_secs(5);
    const CAP: usize = 512;
    let now = Instant::now();
    if requested
        .get(&hash)
        .is_some_and(|t| now.duration_since(*t) < COOLDOWN)
    {
        return false;
    }
    if requested.len() >= CAP {
        requested.retain(|_, t| now.duration_since(*t) < COOLDOWN);
        if requested.len() >= CAP {
            requested.clear();
        }
    }
    requested.insert(hash, now);
    true
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_unspecified()
                && !v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast() && !v6.is_unique_local()
        }
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let config = match parse_args() {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };

    info!(
        network = config.network.as_str(),
        listen = %config.listen,
        peers = ?config.peers,
        static_dir = ?config.static_dir,
        "starting xrpl-light-relay"
    );

    let priv_key = NodePrivateKey::from_secret_key(SecretKey::random());
    let pub_key = priv_key
        .derive_public_key(KeyType::Secp256k1)
        .expect("derive secp256k1 node public key");
    let mut overlay_cfg = OverlayConfig::new(
        pub_key,
        priv_key,
        "127.0.0.1:0".parse().expect("loopback ephemeral addr"),
    );
    overlay_cfg.network_id = config.network.network_id();
    overlay_cfg.transport_mode = TransportMode::Tls;
    overlay_cfg.max_peers = config.max_peers;
    overlay_cfg.user_agent = "challenger-light-relay/0.1.0".to_owned();

    let (overlay, event_rx) = OverlayManager::start(overlay_cfg)
        .await
        .expect("failed to start XRPL overlay manager");

    let (broadcast_tx, _) = broadcast::channel::<BroadcastItem>(4096);

    let state = Arc::new(AppState {
        config: config.clone(),
        overlay: overlay.clone(),
        broadcast_tx,
        pending_proofs: Mutex::new(HashMap::new()),
        cookie_to_proof: Mutex::new(HashMap::new()),
        next_cookie: AtomicU64::new(1),
        proof_cache: RwLock::new(HashMap::new()),
        proof_neg_cache: RwLock::new(HashMap::new()),
        recent_tx_hashes: Mutex::new(HashMap::new()),
        banned_ips: Mutex::new(HashMap::new()),
        proof_rr: AtomicUsize::new(0),
        discovered_peers: Mutex::new(VecDeque::with_capacity(DISCOVERED_PEERS_CAPACITY)),
        cached_unl: RwLock::new(None),
        recent_headers: RwLock::new(VecDeque::with_capacity(RECENT_HEADERS_CAPACITY)),
        latest_ledger_seq: AtomicU64::new(0),
        active_clients: AtomicUsize::new(0),
        clients_per_ip: std::sync::Mutex::new(HashMap::new()),
        validations_relayed: AtomicU64::new(0),
        proposals_relayed: AtomicU64::new(0),
        proofs_served: AtomicU64::new(0),
        proof_cache_hits: AtomicU64::new(0),
        proof_coalesced: AtomicU64::new(0),
        rejected_connections: AtomicU64::new(0),
        rate_limited_requests: AtomicU64::new(0),
        rate_limits: Mutex::new(HashMap::new()),
        submit_rate_limits: Mutex::new(HashMap::new()),
        connect_rate_limits: Mutex::new(HashMap::new()),
        global_proof_window: Mutex::new(VecDeque::new()),
        inflight_upstream: Arc::new(Semaphore::new(config.max_inflight_proofs.max(1))),
        started_at: Instant::now(),
    });

    // Debounced client-count broadcaster (avoids O(N^2) broadcast storms under connect churn).
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut last_sent: usize = 0;
            let mut tick = tokio::time::interval(Duration::from_secs(2));
            loop {
                tick.tick().await;
                let cur = st.active_clients.load(Ordering::Relaxed);
                if cur != last_sent {
                    last_sent = cur;
                    if let Ok(json) = serde_json::to_string(&ServerMsg::Clients { active: cur }) {
                        let _ = st.broadcast_tx.send(BroadcastItem::Text(Arc::new(json)));
                    }
                }
            }
        });
    }

    // Background UNL fetcher (caches raw signed JSON so phones avoid CORS while verifying locally).
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                match fetch_unl_json(&st.config.unl_url).await {
                    Ok(body) => {
                        info!(bytes = body.len(), url = %st.config.unl_url, "refreshed signed UNL");
                        *st.cached_unl.write().await = Some(body);
                    }
                    Err(e) => warn!(error = %e, url = %st.config.unl_url, "failed to fetch UNL"),
                }
                tokio::time::sleep(UNL_REFRESH_INTERVAL).await;
            }
        });
    }

    // Background peer connector / reconnect loop.
    {
        let st = Arc::clone(&state);
        tokio::spawn(run_peer_connector(st));
    }

    // Overlay event loop: fan out validations, manifests, headers, and proof responses.
    {
        let st = Arc::clone(&state);
        tokio::spawn(run_overlay_loop(st, event_rx));
    }

    let app = Router::new()
        .route("/ws", get(ws_handler))
        .route("/health", get(health_handler))
        .route("/unl", get(unl_handler))
        .fallback(get(static_handler))
        .with_state(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .expect("failed to bind HTTP/WS listener");
    info!(addr = %config.listen, "relay listening");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .expect("HTTP server failed");
}

async fn run_peer_connector(state: Arc<AppState>) {
    let mut attempt: u64 = 0;
    loop {
        let current = state.overlay.peers().await;
        if current.len() < state.config.max_peers {
            // 1. Dial configured seed hubs if needed.
            if current.len() < state.config.peers.len().min(state.config.max_peers) {
                for target in &state.config.peers {
                    let connected_addrs: HashSet<SocketAddr> = state
                        .overlay
                        .peers()
                        .await
                        .into_iter()
                        .map(|p| p.addr)
                        .collect();
                    match lookup_host(target).await {
                        Ok(addrs) => {
                            for addr in addrs {
                                if connected_addrs.contains(&addr) {
                                    continue;
                                }
                                info!(target = %target, addr = %addr, "dialing XRPL hub");
                                match state
                                    .overlay
                                    .connect_with_mode(addr, TransportMode::Tls)
                                    .await
                                {
                                    Ok(peer_id) => {
                                        info!(peer_id = %peer_id, addr = %addr, "connected to XRPL hub");
                                        break;
                                    }
                                    Err(e) => {
                                        warn!(target = %target, addr = %addr, error = %e, "hub dial failed");
                                    }
                                }
                            }
                        }
                        Err(e) => warn!(target = %target, error = %e, "DNS lookup failed"),
                    }
                }
            }

            // 2. Top up remaining slots from mtENDPOINTS-discovered public peers so
            // self-hosted relays spread across the XRPL mesh instead of crowding seed hubs.
            while state.overlay.peers().await.len() < state.config.max_peers {
                let next_addr = { state.discovered_peers.lock().await.pop_front() };
                let Some(addr) = next_addr else {
                    break;
                };
                let connected_addrs: HashSet<SocketAddr> = state
                    .overlay
                    .peers()
                    .await
                    .into_iter()
                    .map(|p| p.addr)
                    .collect();
                if connected_addrs.contains(&addr) {
                    continue;
                }
                debug!(addr = %addr, "dialing discovered XRPL peer");
                match state
                    .overlay
                    .connect_with_mode(addr, TransportMode::Tls)
                    .await
                {
                    Ok(peer_id) => {
                        info!(peer_id = %peer_id, addr = %addr, "connected to discovered peer");
                    }
                    Err(e) => {
                        debug!(addr = %addr, error = %e, "discovered peer dial failed");
                    }
                }
            }
        }
        attempt += 1;
        let sleep_secs = if state.overlay.peers().await.is_empty() {
            (attempt * 2).min(15)
        } else {
            attempt = 0;
            20
        };
        tokio::time::sleep(Duration::from_secs(sleep_secs)).await;
    }
}

async fn run_overlay_loop(
    state: Arc<AppState>,
    mut event_rx: tokio::sync::mpsc::Receiver<OverlayEvent>,
) {
    let mut seen_validations: VecDeque<Hash256> = VecDeque::with_capacity(DEDUP_CAPACITY);
    let mut seen_set: HashSet<Hash256> = HashSet::with_capacity(DEDUP_CAPACITY);
    let mut requested_headers: HashMap<Hash256, Instant> = HashMap::new();

    while let Some(event) = event_rx.recv().await {
        match event {
            OverlayEvent::PeerConnected(info) => {
                info!(peer_id = %info.id, addr = %info.addr, ua = ?info.user_agent, "peer active");
                broadcast_peer_list(&state).await;
                if let Some(hash) = info.closed_ledger {
                    request_ledger_header(&state.overlay, info.id, hash).await;
                }
            }
            OverlayEvent::PeerDisconnected {
                peer_id, reason, ..
            } => {
                warn!(peer_id = %peer_id, reason = %reason, "peer disconnected");
                broadcast_peer_list(&state).await;
            }
            OverlayEvent::Message {
                peer_id, message, ..
            } => match message {
                PeerMessage::ProposeSet(prop) => {
                    if prop.node_pub_key.len() <= u8::MAX as usize
                        && prop.signature.len() <= u16::MAX as usize
                    {
                        let mut payload =
                            Vec::with_capacity(75 + prop.node_pub_key.len() + prop.signature.len());
                        payload.extend_from_slice(&prop.propose_seq.to_be_bytes());
                        payload.extend_from_slice(&prop.close_time.to_be_bytes());
                        payload.extend_from_slice(prop.previous_ledger.as_bytes());
                        payload.extend_from_slice(prop.current_tx_hash.as_bytes());
                        payload.push(prop.node_pub_key.len() as u8);
                        payload.extend_from_slice(&prop.node_pub_key);
                        payload.extend_from_slice(&(prop.signature.len() as u16).to_be_bytes());
                        payload.extend_from_slice(&prop.signature);
                        let dedup_key = Hash256(xrpl_crypto::sha512_half(&payload));
                        if seen_set.insert(dedup_key) {
                            if seen_validations.len() >= DEDUP_CAPACITY {
                                if let Some(old) = seen_validations.pop_front() {
                                    seen_set.remove(&old);
                                }
                            }
                            seen_validations.push_back(dedup_key);
                            state.proposals_relayed.fetch_add(1, Ordering::Relaxed);
                            let _ = state
                                .broadcast_tx
                                .send(BroadcastItem::Binary(pack_binary_frame(0x04, &payload)));
                        }
                    }
                }
                PeerMessage::Validation(val) => {
                    let key = val.key();
                    if seen_set.insert(key) {
                        if seen_validations.len() >= DEDUP_CAPACITY {
                            if let Some(old) = seen_validations.pop_front() {
                                seen_set.remove(&old);
                            }
                        }
                        seen_validations.push_back(key);

                        // Peek at the ledger hash in the validation so we can fetch its raw header.
                        if let Ok(obj) = deserialize_with_options(&val.validation, false) {
                            if let Some(lh) = obj.get_h256(&sf::LEDGER_HASH) {
                                if should_request_header(&mut requested_headers, lh) {
                                    request_ledger_header(&state.overlay, peer_id, lh).await;
                                }
                            }
                        }

                        state.validations_relayed.fetch_add(1, Ordering::Relaxed);
                        let frame = pack_binary_frame(BIN_TAG_VALIDATION, &val.validation);
                        let _ = state.broadcast_tx.send(BroadcastItem::Binary(frame));
                    }
                }
                PeerMessage::Manifests(manifests) => {
                    for m in manifests.list {
                        let frame = pack_binary_frame(BIN_TAG_MANIFEST, &m.stobject);
                        let _ = state.broadcast_tx.send(BroadcastItem::Binary(frame));
                    }
                }
                PeerMessage::Endpoints(eps) => {
                    for ep in eps.endpoints_v2 {
                        if let Ok(addr) = ep.endpoint.parse::<SocketAddr>() {
                            state.add_discovered_peer(addr).await;
                        }
                    }
                }
                PeerMessage::LedgerData(data) => {
                    if data.info_type == TMLedgerInfoType::LiBase {
                        if let Some(first) = data.nodes.first() {
                            if let Some((header, raw_118)) = extract_header(&first.nodedata) {
                                let hash = Hash256(header.hash);
                                let frame = pack_binary_frame(BIN_TAG_LEDGER_HEADER, raw_118);
                                state
                                    .record_header(hash, header.ledger_seq, Arc::clone(&frame))
                                    .await;
                                let _ = state.broadcast_tx.send(BroadcastItem::Binary(frame));
                            }
                        }
                    } else if matches!(
                        data.info_type,
                        TMLedgerInfoType::LiAsNode | TMLedgerInfoType::LiTxNode
                    ) {
                        if let Some(cookie) = data.request_cookie {
                            let entry = state.cookie_to_proof.lock().await.get(&cookie).copied();
                            if let Some((proof_key, has_fallback)) = entry {
                                let mut resp = ledger_data_to_proof_response(proof_key, data);
                                let is_usable = resp.error.is_none() && !resp.path.is_empty();
                                if !is_usable && has_fallback {
                                    continue;
                                }
                                state.cookie_to_proof.lock().await.remove(&cookie);
                                if resp.ledger_header.is_none() {
                                    resp.ledger_header =
                                        state.get_cached_header_raw(&proof_key.0).await;
                                }
                                if is_usable {
                                    state.put_cached_proof(proof_key, resp.clone()).await;
                                }
                                if let Some(waiters) =
                                    state.pending_proofs.lock().await.remove(&proof_key)
                                {
                                    for tx in waiters {
                                        let _ = tx.send(resp.clone());
                                    }
                                }
                            }
                        }
                    }
                }
                PeerMessage::StatusChange(st) => {
                    if let Some(lh) = st.ledger_hash {
                        if should_request_header(&mut requested_headers, lh) {
                            request_ledger_header(&state.overlay, peer_id, lh).await;
                        }
                    }
                }
                PeerMessage::ProofPathResponse(resp) => {
                    let key = (resp.ledger_hash, resp.key, resp.map_type);
                    if resp.error.is_none() {
                        state.put_cached_proof(key, resp.clone()).await;
                    }
                    let waiters = {
                        let mut pending = state.pending_proofs.lock().await;
                        pending.remove(&key)
                    };
                    if let Some(waiters) = waiters {
                        for tx in waiters {
                            let _ = tx.send(resp.clone());
                        }
                    }
                }
                _ => {}
            },
        }
    }
}

fn extract_header(raw: &[u8]) -> Option<(LedgerHeader, &[u8])> {
    if raw.len() == LEDGER_HEADER_RAW_LEN {
        let hdr = LedgerHeader::decode_raw(raw, false).ok()?;
        Some((hdr, raw))
    } else if raw.len() == LEDGER_HEADER_HASHED_LEN {
        let hdr = LedgerHeader::decode_raw(raw, true).ok()?;
        Some((hdr, &raw[..LEDGER_HEADER_RAW_LEN]))
    } else {
        None
    }
}

async fn request_ledger_header(overlay: &OverlayHandle, peer_id: PeerId, ledger_hash: Hash256) {
    let req = TMGetLedger {
        itype: TMLedgerInfoType::LiBase,
        ltype: Some(TMLedgerType::LtClosed),
        ledger_hash: Some(ledger_hash),
        ledger_seq: None,
        node_ids: Vec::new(),
        request_cookie: None,
        query_type: None,
        query_depth: None,
    };
    if let Err(e) = overlay.request_ledger(peer_id, req).await {
        debug!(peer_id = %peer_id, error = %e, "failed to request ledger header");
    }
}

async fn broadcast_peer_list(state: &Arc<AppState>) {
    let peers = state.overlay.peers().await;
    let endpoints = peers.iter().map(|p| p.addr.to_string()).collect();
    let msg = ServerMsg::Peers {
        count: peers.len(),
        endpoints,
    };
    if let Ok(json) = serde_json::to_string(&msg) {
        let _ = state.broadcast_tx.send(BroadcastItem::Text(Arc::new(json)));
    }
}

async fn health_handler(State(state): State<Arc<AppState>>) -> Response {
    let peers = state.overlay.peers().await;
    let latest = state.latest_ledger_seq.load(Ordering::Relaxed);
    let discovered = state.discovered_peers.lock().await.len();
    let unique_ips = state
        .clients_per_ip
        .lock()
        .map(|m| m.len())
        .unwrap_or(0);
    let active_bans = {
        let now = Instant::now();
        state
            .banned_ips
            .lock()
            .await
            .values()
            .filter(|&&until| until > now)
            .count()
    };
    let body = serde_json::json!({
        "status": "ok",
        "network": state.config.network.as_str(),
        "peers": peers.len(),
        "discovered_peers": discovered,
        "clients": state.active_clients.load(Ordering::Relaxed),
        "unique_client_ips": unique_ips,
        "max_clients": state.config.max_clients,
        "max_clients_per_ip": state.config.max_clients_per_ip,
        "validations_relayed": state.validations_relayed.load(Ordering::Relaxed),
        "proposals_relayed": state.proposals_relayed.load(Ordering::Relaxed),
        "proofs_served": state.proofs_served.load(Ordering::Relaxed),
        "proof_cache_hits": state.proof_cache_hits.load(Ordering::Relaxed),
        "proof_coalesced": state.proof_coalesced.load(Ordering::Relaxed),
        "rejected_connections": state.rejected_connections.load(Ordering::Relaxed),
        "rate_limited_requests": state.rate_limited_requests.load(Ordering::Relaxed),
        "banned_ips": active_bans,
        "latest_ledger_seq": if latest > 0 { Some(latest) } else { None },
        "unl_cached": state.cached_unl.read().await.is_some(),
        "uptime_secs": state.started_at.elapsed().as_secs(),
    });
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*".parse().unwrap());
    headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    (StatusCode::OK, headers, body.to_string()).into_response()
}

async fn unl_handler(State(state): State<Arc<AppState>>) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*".parse().unwrap());
    headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    headers.insert(
        header::CACHE_CONTROL,
        "public, max-age=60, s-maxage=120".parse().unwrap(),
    );

    if let Some(body) = state.cached_unl.read().await.clone() {
        return (StatusCode::OK, headers, body).into_response();
    }
    match fetch_unl_json(&state.config.unl_url).await {
        Ok(body) => {
            *state.cached_unl.write().await = Some(body.clone());
            (StatusCode::OK, headers, body).into_response()
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            headers,
            serde_json::json!({ "error": format!("failed to fetch UNL: {e}") }).to_string(),
        )
            .into_response(),
    }
}

enum SlotError {
    GlobalCap,
    PerIpCap,
}

struct ClientSlotGuard {
    state: Arc<AppState>,
    ip: IpAddr,
    active: usize,
}

impl ClientSlotGuard {
    fn try_acquire(state: Arc<AppState>, ip: IpAddr) -> Result<Self, SlotError> {
        // Enforce per-IP concurrent connection cap first.
        {
            let mut per_ip = state
                .clients_per_ip
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let entry = per_ip.entry(ip).or_insert(0);
            if *entry >= state.config.max_clients_per_ip {
                return Err(SlotError::PerIpCap);
            }
            *entry += 1;
        }
        let max = state.config.max_clients;
        let prev = match state.active_clients.try_update(
            Ordering::AcqRel,
            Ordering::Acquire,
            |cur| (cur < max).then_some(cur + 1),
        ) {
            Ok(p) => p,
            Err(_) => {
                let mut per_ip = state
                    .clients_per_ip
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(cnt) = per_ip.get_mut(&ip) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        per_ip.remove(&ip);
                    }
                }
                return Err(SlotError::GlobalCap);
            }
        };
        Ok(Self {
            state,
            ip,
            active: prev + 1,
        })
    }
}

impl Drop for ClientSlotGuard {
    fn drop(&mut self) {
        self.state.active_clients.fetch_sub(1, Ordering::AcqRel);
        let mut per_ip = self
            .state
            .clients_per_ip
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(cnt) = per_ip.get_mut(&self.ip) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                per_ip.remove(&self.ip);
            }
        }
    }
}

fn is_origin_allowed(headers: &HeaderMap, allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        // Non-browser clients (CLI, SDK) do not send an Origin header.
        return true;
    };
    let norm = origin.trim().trim_end_matches('/').to_ascii_lowercase();
    allowed.iter().any(|a| a == &norm)
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AppState>>,
) -> Response {
    if !is_origin_allowed(&headers, &state.config.allowed_origins) {
        state.rejected_connections.fetch_add(1, Ordering::Relaxed);
        return (StatusCode::FORBIDDEN, "origin not allowed").into_response();
    }
    let client_ip = normalize_client_ip(extract_client_ip(&headers, addr.ip()));
    if state.is_ip_banned(client_ip).await {
        state.rejected_connections.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily banned due to abusive traffic",
        )
            .into_response();
    }
    if !state.check_connect_rate_limit(client_ip).await {
        state.rejected_connections.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many WebSocket connection attempts",
        )
            .into_response();
    }
    let slot = match ClientSlotGuard::try_acquire(Arc::clone(&state), client_ip) {
        Ok(s) => s,
        Err(SlotError::PerIpCap) => {
            state.rejected_connections.fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::TOO_MANY_REQUESTS,
                "too many concurrent connections from this IP",
            )
                .into_response();
        }
        Err(SlotError::GlobalCap) => {
            state.rejected_connections.fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "relay at max client capacity",
            )
                .into_response();
        }
    };
    ws.max_message_size(64 * 1024)
        .on_upgrade(move |socket| handle_ws_client(socket, client_ip, state, slot))
}

/// Normalizes IPv6 client addresses to their `/64` prefix so a single host
/// cannot rotate across 2^64 addresses to bypass per-IP limits.
fn normalize_client_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

fn is_trusted_proxy_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || ((v6.segments()[0] & 0xfe00) == 0xfc00)
        }
    }
}

/// Extracts the real client IP from `CF-Connecting-IP` or `X-Forwarded-For` when
/// behind a trusted loopback or private/Docker bridge reverse proxy (`cloudflared`, Caddy).
fn extract_client_ip(headers: &HeaderMap, peer_ip: IpAddr) -> IpAddr {
    if !is_trusted_proxy_ip(peer_ip) {
        return peer_ip;
    }
    if let Some(ip) = headers
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return ip;
    }
    if let Some(ip) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.rsplit(',').next())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return ip;
    }
    peer_ip
}

async fn handle_ws_client(
    socket: WebSocket,
    ip: IpAddr,
    state: Arc<AppState>,
    slot: ClientSlotGuard,
) {
    let active = slot.active;
    let (mut ws_tx, mut ws_rx) = socket.split();
    let mut rx = state.broadcast_tx.subscribe();

    // Send hello + recent cached headers so newly joined phones hydrate immediately.
    let peers = state.overlay.peers().await;
    let latest = state.latest_ledger_seq.load(Ordering::Relaxed);
    let hello = ServerMsg::Hello {
        network: state.config.network.as_str().to_owned(),
        publisher_key: state.config.publisher_key.clone(),
        unl_url: state.config.unl_url.clone(),
        peers: peers.len(),
        active_clients: active,
        latest_ledger_seq: if latest > 0 {
            Some(latest as u32)
        } else {
            None
        },
    };
    if let Ok(json) = serde_json::to_string(&hello) {
        if ws_tx.send(Message::Text(json)).await.is_err() {
            return;
        }
    }

    let recent: Vec<Arc<Vec<u8>>> = state
        .recent_headers
        .read()
        .await
        .iter()
        .rev()
        .take(5)
        .map(|(_, _, frame)| Arc::clone(frame))
        .collect();
    for frame in recent.into_iter().rev() {
        let _ = ws_tx.send(Message::Binary(frame.as_ref().clone())).await;
    }

    let (direct_tx, mut direct_rx) = tokio::sync::mpsc::channel::<String>(32);
    let conn_inflight = Arc::new(Semaphore::new(4));
    let mut frame_window: VecDeque<Instant> = VecDeque::with_capacity(64);
    let mut bad_frames: u32 = 0;
    const WS_SEND_TIMEOUT: Duration = Duration::from_secs(5);
    const MAX_FRAMES_PER_10S: usize = 60;
    const MAX_BAD_FRAMES: u32 = 10;

    loop {
        tokio::select! {
            bcast = rx.recv() => {
                match bcast {
                    Ok(BroadcastItem::Text(text)) => {
                        if tokio::time::timeout(WS_SEND_TIMEOUT, ws_tx.send(Message::Text(text.as_ref().clone()))).await.map_or(true, |r| r.is_err()) {
                            break;
                        }
                    }
                    Ok(BroadcastItem::Binary(bytes)) => {
                        if tokio::time::timeout(WS_SEND_TIMEOUT, ws_tx.send(Message::Binary(bytes.as_ref().clone()))).await.map_or(true, |r| r.is_err()) {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            Some(text) = direct_rx.recv() => {
                if tokio::time::timeout(WS_SEND_TIMEOUT, ws_tx.send(Message::Text(text))).await.map_or(true, |r| r.is_err()) {
                    break;
                }
            }
            incoming = ws_rx.next() => {
                // Per-connection inbound frame flood limit (60 frames / 10s).
                if matches!(incoming, Some(Ok(Message::Text(_) | Message::Binary(_) | Message::Ping(_)))) {
                    let now = Instant::now();
                    let cutoff = now.checked_sub(Duration::from_secs(10)).unwrap_or(now);
                    while frame_window.front().is_some_and(|&t| t < cutoff) {
                        frame_window.pop_front();
                    }
                    if frame_window.len() >= MAX_FRAMES_PER_10S {
                        state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                        state.ban_ip(ip, Duration::from_secs(300)).await;
                        warn!(%ip, "banned client for 5m due to WS frame flood");
                        break;
                    }
                    frame_window.push_back(now);
                }
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        match serde_json::from_str::<ClientMsg>(&text) {
                            Ok(ClientMsg::Ping) => {
                                if tokio::time::timeout(WS_SEND_TIMEOUT, ws_tx.send(Message::Pong(Vec::new()))).await.map_or(true, |r| r.is_err()) {
                                    break;
                                }
                            }
                            Ok(ClientMsg::ProofReq { id, ledger_hash, key, map_type }) => {
                                if !state.check_proof_rate_limit(ip).await {
                                    let err = ServerMsg::ProofRes {
                                        id,
                                        ledger_hash,
                                        key,
                                        map_type,
                                        ledger_header_hex: None,
                                        path_hex: Vec::new(),
                                        error: Some("rate limit exceeded".to_owned()),
                                    };
                                    if let Ok(j) = serde_json::to_string(&err) {
                                        let _ = direct_tx.try_send(j);
                                    }
                                    continue;
                                }
                                let Ok(conn_permit) = Arc::clone(&conn_inflight).try_acquire_owned() else {
                                    state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                                    let err = ServerMsg::ProofRes {
                                        id,
                                        ledger_hash,
                                        key,
                                        map_type,
                                        ledger_header_hex: None,
                                        path_hex: Vec::new(),
                                        error: Some("too many concurrent requests on this connection".to_owned()),
                                    };
                                    if let Ok(j) = serde_json::to_string(&err) {
                                        let _ = direct_tx.try_send(j);
                                    }
                                    continue;
                                };
                                let Ok(global_permit) = Arc::clone(&state.inflight_upstream).try_acquire_owned() else {
                                    state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                                    let err = ServerMsg::ProofRes {
                                        id,
                                        ledger_hash,
                                        key,
                                        map_type,
                                        ledger_header_hex: None,
                                        path_hex: Vec::new(),
                                        error: Some("relay busy; try again shortly".to_owned()),
                                    };
                                    if let Ok(j) = serde_json::to_string(&err) {
                                        let _ = direct_tx.try_send(j);
                                    }
                                    continue;
                                };
                                let st = Arc::clone(&state);
                                let reply_tx = direct_tx.clone();
                                tokio::spawn(async move {
                                    let _permits = (conn_permit, global_permit);
                                    let res = handle_proof_request(&st, id, ledger_hash, key, map_type).await;
                                    if let Ok(j) = serde_json::to_string(&res) {
                                        let _ = reply_tx.send(j).await;
                                    }
                                });
                            }
                            Ok(ClientMsg::SubmitTx { id, tx_blob }) => {
                                if !state.check_submit_rate_limit(ip).await {
                                    let err = ServerMsg::SubmitRes {
                                        id,
                                        tx_hash: None,
                                        peers_sent: 0,
                                        error: Some("submit rate limit exceeded (max 10/min per IP)".to_owned()),
                                    };
                                    if let Ok(j) = serde_json::to_string(&err) {
                                        let _ = direct_tx.try_send(j);
                                    }
                                    continue;
                                }
                                let Ok(conn_permit) = Arc::clone(&conn_inflight).try_acquire_owned() else {
                                    state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                                    let err = ServerMsg::SubmitRes {
                                        id,
                                        tx_hash: None,
                                        peers_sent: 0,
                                        error: Some("too many concurrent requests on this connection".to_owned()),
                                    };
                                    if let Ok(j) = serde_json::to_string(&err) {
                                        let _ = direct_tx.try_send(j);
                                    }
                                    continue;
                                };
                                let Ok(global_permit) = Arc::clone(&state.inflight_upstream).try_acquire_owned() else {
                                    state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                                    let err = ServerMsg::SubmitRes {
                                        id,
                                        tx_hash: None,
                                        peers_sent: 0,
                                        error: Some("relay busy; try again shortly".to_owned()),
                                    };
                                    if let Ok(j) = serde_json::to_string(&err) {
                                        let _ = direct_tx.try_send(j);
                                    }
                                    continue;
                                };
                                let st = Arc::clone(&state);
                                let reply_tx = direct_tx.clone();
                                tokio::spawn(async move {
                                    let _permits = (conn_permit, global_permit);
                                    let res = handle_submit_tx(&st, id, tx_blob).await;
                                    if let Ok(j) = serde_json::to_string(&res) {
                                        let _ = reply_tx.send(j).await;
                                    }
                                });
                            }
                            Err(e) => {
                                bad_frames += 1;
                                if bad_frames >= MAX_BAD_FRAMES {
                                    state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                                    state.ban_ip(ip, Duration::from_secs(300)).await;
                                    warn!(%ip, "banned client for 5m due to repeated malformed frames");
                                    break;
                                }
                                let err = ServerMsg::Error { message: format!("invalid request: {e}") };
                                if let Ok(j) = serde_json::to_string(&err) {
                                    let _ = direct_tx.try_send(j);
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if tokio::time::timeout(WS_SEND_TIMEOUT, ws_tx.send(Message::Pong(p))).await.map_or(true, |r| r.is_err()) {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
    drop(slot);
}

async fn handle_submit_tx(state: &Arc<AppState>, id: String, tx_blob_hex: String) -> ServerMsg {
    const MAX_TX_BLOB_BYTES: usize = 64 * 1024;
    let make_err = |msg: String| ServerMsg::SubmitRes {
        id: id.clone(),
        tx_hash: None,
        peers_sent: 0,
        error: Some(msg),
    };
    let trimmed = tx_blob_hex.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TX_BLOB_BYTES * 2 {
        return make_err("tx_blob is empty or exceeds 64 KiB limit".to_owned());
    }
    let Ok(raw_tx) = hex::decode(trimmed) else {
        return make_err("malformed hex tx_blob".to_owned());
    };
    let tm_tx = TMTransaction {
        raw_transaction: raw_tx,
        status: TransactionStatus::TsNew,
        receive_timestamp: None,
        deferred: None,
    };
    let tx_obj = match tm_tx.decode_stobject() {
        Ok(o) => o,
        Err(e) => return make_err(format!("invalid canonical XRPL transaction: {e}")),
    };
    if tx_obj.get_vl(&sf::TXN_SIGNATURE).is_none() && tx_obj.get_array(&sf::SIGNERS).is_none() {
        return make_err("unsigned transaction rejected (sign locally in your wallet)".to_owned());
    }
    if tx_obj.get_account(&sf::ACCOUNT).is_none() || tx_obj.get_amount(&sf::FEE).is_none() {
        return make_err("transaction missing required Account or Fee field".to_owned());
    }
    if let Some(sig) = tx_obj.get_vl(&sf::TXN_SIGNATURE) {
        if sig.is_empty() || sig.len() > 72 {
            return make_err("invalid TxnSignature length".to_owned());
        }
        if let Some(pk) = tx_obj.get_vl(&sf::SIGNING_PUB_KEY) {
            if !pk.is_empty() && pk.len() != 33 {
                return make_err("invalid SigningPubKey length (expected 33 bytes)".to_owned());
            }
        }
    }
    let tx_id = tm_tx.transaction_id();
    if !state.record_tx_if_new(tx_id).await {
        return make_err("duplicate transaction already relayed recently".to_owned());
    }
    let tx_hash = hex::encode(tx_id.as_bytes()).to_uppercase();
    let peers_sent = state.overlay.broadcast_transaction(tm_tx).await;
    if peers_sent == 0 {
        return make_err("no connected XRPL peers available to broadcast".to_owned());
    }
    info!(tx_hash = %tx_hash, peers_sent, "relayed signed tx_blob to XRPL P2P hubs");
    ServerMsg::SubmitRes {
        id,
        tx_hash: Some(tx_hash),
        peers_sent,
        error: None,
    }
}

async fn handle_proof_request(
    state: &Arc<AppState>,
    id: String,
    ledger_hash_hex: String,
    key_hex: String,
    map_type_str: String,
) -> ServerMsg {
    let make_err = |msg: String| ServerMsg::ProofRes {
        id: id.clone(),
        ledger_hash: ledger_hash_hex.clone(),
        key: key_hex.clone(),
        map_type: map_type_str.clone(),
        ledger_header_hex: None,
        path_hex: Vec::new(),
        error: Some(msg),
    };

    let Ok(lh_bytes) = hex::decode(&ledger_hash_hex) else {
        return make_err("invalid ledger_hash hex".to_owned());
    };
    let Ok(lh_arr): Result<[u8; 32], _> = lh_bytes.try_into() else {
        return make_err("ledger_hash must be 32 bytes".to_owned());
    };
    let Ok(key_bytes) = hex::decode(&key_hex) else {
        return make_err("invalid key hex".to_owned());
    };
    let Ok(key_arr): Result<[u8; 32], _> = key_bytes.try_into() else {
        return make_err("key must be 32 bytes".to_owned());
    };
    let map_type = match map_type_str.as_str() {
        "state" => TMLedgerMapType::LmAccountState,
        "tx" | "transaction" => TMLedgerMapType::LmTransaction,
        other => return make_err(format!("invalid map_type '{other}' (expected state or tx)")),
    };

    let ledger_hash = Hash256(lh_arr);
    let key = Hash256(key_arr);
    let proof_key = (ledger_hash, key, map_type);

    // 1. Fast path: serve from 30s positive cache or 20s negative cache (zero XRPL hub load).
    if let Some(resp) = state.get_cached_proof(&proof_key).await {
        state.proofs_served.fetch_add(1, Ordering::Relaxed);
        state.proof_cache_hits.fetch_add(1, Ordering::Relaxed);
        return format_proof_res(id, ledger_hash_hex, key_hex, map_type_str, resp);
    }
    if let Some(cached_err) = state.get_neg_cached_proof(&proof_key).await {
        state.proof_cache_hits.fetch_add(1, Ordering::Relaxed);
        return make_err(cached_err);
    }

    let peers = state.overlay.peers().await;
    if peers.is_empty() {
        return make_err("relay has no connected XRPL peers yet".to_owned());
    }

    // 2. Coalesce concurrent identical requests so only the first caller hits a hub.
    let (tx, mut rx) = oneshot::channel();
    let is_first = {
        let mut pending = state.pending_proofs.lock().await;
        let entry = pending.entry(proof_key).or_default();
        let first = entry.is_empty();
        entry.push(tx);
        first
    };

    if !is_first {
        state.proof_coalesced.fetch_add(1, Ordering::Relaxed);
        return match tokio::time::timeout(PROOF_TIMEOUT, rx).await {
            Ok(Ok(resp)) => {
                state.proofs_served.fetch_add(1, Ordering::Relaxed);
                format_proof_res(id, ledger_hash_hex, key_hex, map_type_str, resp)
            }
            Ok(Err(_)) => make_err("proof request cancelled".to_owned()),
            Err(_) => make_err("timed out waiting for peer proof response".to_owned()),
        };
    }

    // 3. Single-peer round-robin routing using universal TMGetLedger(LiAsNode/LiTxNode)
    //    which EVERY rippled hub answers (unlike optional mtPROOF_PATH_REQ).
    //    Request depths 0..=11 along `key` in a single 1-RTT packet.
    let itype = match map_type {
        TMLedgerMapType::LmAccountState => TMLedgerInfoType::LiAsNode,
        TMLedgerMapType::LmTransaction => TMLedgerInfoType::LiTxNode,
    };
    let mut node_ids = Vec::with_capacity(12);
    for depth in 0u8..=11 {
        if let Ok(nid) = SHAMapNodeID::new(depth, *key.as_bytes()) {
            node_ids.push(nid.to_bytes());
        }
    }
    let cookie = ((state.next_cookie.fetch_add(1, Ordering::Relaxed) & 0x7fff_ffff) as u32).max(1);
    state
        .cookie_to_proof
        .lock()
        .await
        .insert(cookie, (proof_key, peers.len() > 1));

    let msg = PeerMessage::GetLedger(TMGetLedger {
        itype,
        ltype: Some(TMLedgerType::LtClosed),
        ledger_hash: Some(ledger_hash),
        ledger_seq: None,
        node_ids,
        request_cookie: Some(u64::from(cookie)),
        query_type: None,
        query_depth: Some(1),
    });

    let idx = state.proof_rr.fetch_add(1, Ordering::Relaxed) % peers.len();
    let primary = peers[idx].id;

    let outcome: Result<TMProofPathResponse, String> = async {
        if state.overlay.send_to(primary, &msg).await.is_err() {
            if peers.len() > 1 {
                let fallback = peers[(idx + 1) % peers.len()].id;
                if state.overlay.send_to(fallback, &msg).await.is_err() {
                    return Err("failed to send proof request to peers".to_owned());
                }
            } else {
                return Err("failed to send proof request to peer".to_owned());
            }
        }

        let first_wait = if peers.len() > 1 {
            PROOF_FIRST_TRY_TIMEOUT
        } else {
            PROOF_TIMEOUT
        };

        match tokio::time::timeout(first_wait, &mut rx).await {
            Ok(Ok(resp)) => return Ok(resp),
            Ok(Err(_)) => return Err("proof request cancelled".to_owned()),
            Err(_) if peers.len() > 1 => {
                // Fan out to all remaining connected peers on fallback.
                for (i, p) in peers.iter().enumerate() {
                    if i != idx {
                        let _ = state.overlay.send_to(p.id, &msg).await;
                    }
                }
            }
            Err(_) => return Err("timed out waiting for peer proof response".to_owned()),
        }

        let remaining = PROOF_TIMEOUT.saturating_sub(PROOF_FIRST_TRY_TIMEOUT);
        match tokio::time::timeout(remaining, rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) => Err("proof request cancelled".to_owned()),
            Err(_) => Err("timed out waiting for peer proof response".to_owned()),
        }
    }
    .await;

    state.cookie_to_proof.lock().await.remove(&cookie);
    match outcome {
        Ok(resp) => {
            state.proofs_served.fetch_add(1, Ordering::Relaxed);
            format_proof_res(id, ledger_hash_hex, key_hex, map_type_str, resp)
        }
        Err(err) => {
            state.pending_proofs.lock().await.remove(&proof_key);
            state.put_neg_cached_proof(proof_key, err.clone()).await;
            make_err(err)
        }
    }
}

/// Converts a `TMLedgerData(LiAsNode/LiTxNode)` reply into a `TMProofPathResponse` ordered from
/// terminal node (`path[0]`) to root (`path[last]`), matching `SHAMapProof::verify`.
fn ledger_data_to_proof_response(proof_key: ProofKey, data: TMLedgerData) -> TMProofPathResponse {
    let (ledger_hash, key, map_type) = proof_key;
    if let Some(err) = data.error {
        return TMProofPathResponse {
            key,
            ledger_hash,
            map_type,
            ledger_header: None,
            path: Vec::new(),
            error: Some(err),
        };
    }

    // Collect (depth, nodedata) for nodes that lie along `key`'s nibble path.
    // Supports both XRPL/2.3 (`node.id` for inner, `node.depth` for leaf) and legacy `node.nodeid`.
    let mut by_depth: Vec<(u8, Vec<u8>)> = Vec::with_capacity(data.nodes.len());
    for node in data.nodes {
        let Ok(decoded) = DecodedNode::from_wire_bytes(&node.nodedata) else {
            continue;
        };
        let nid = if let Some(raw_id) = node.id.as_deref().or(node.nodeid.as_deref()) {
            let Ok(nid) = SHAMapNodeID::from_bytes(raw_id) else {
                continue;
            };
            nid
        } else if let (Some(d), DecodedNode::Leaf { key: leaf_key, .. }) = (node.depth, &decoded) {
            let Ok(nid) = SHAMapNodeID::new(d as u8, *leaf_key) else {
                continue;
            };
            nid
        } else {
            continue;
        };
        if !nid.is_prefix_of(key.as_bytes()) {
            continue;
        }
        if !by_depth.iter().any(|(d, _)| *d == nid.depth()) {
            by_depth.push((nid.depth(), node.nodedata));
        }
    }

    // Order from deepest (terminal) node to root (depth 0).
    by_depth.sort_by_key(|a| std::cmp::Reverse(a.0));
    let path: Vec<Vec<u8>> = by_depth.into_iter().map(|(_, blob)| blob).collect();

    TMProofPathResponse {
        key,
        ledger_hash,
        map_type,
        ledger_header: None,
        path,
        error: None,
    }
}

fn format_proof_res(
    id: String,
    ledger_hash: String,
    key: String,
    map_type: String,
    resp: TMProofPathResponse,
) -> ServerMsg {
    ServerMsg::ProofRes {
        id,
        ledger_hash,
        key,
        map_type,
        ledger_header_hex: resp.ledger_header.map(hex::encode),
        path_hex: resp.path.into_iter().map(hex::encode).collect(),
        error: resp.error.map(|e| format!("{e:?}")),
    }
}

async fn static_handler(uri: Uri, State(state): State<Arc<AppState>>) -> Response {
    let Some(root) = &state.config.static_dir else {
        return (
            StatusCode::NOT_FOUND,
            "xrpl-light-relay: connect via WebSocket at /ws, health at /health, UNL at /unl",
        )
            .into_response();
    };

    let req_path = uri.path().trim_start_matches('/');
    let rel = if req_path.is_empty() {
        PathBuf::from("index.html")
    } else {
        PathBuf::from(req_path)
    };

    // Prevent path traversal.
    for comp in rel.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return StatusCode::FORBIDDEN.into_response();
        }
    }

    let full = root.join(&rel);
    match tokio::fs::read(&full).await {
        Ok(bytes) => {
            let mime = mime_for_path(&full);
            let cache_ctl = match full.extension().and_then(|e| e.to_str()).unwrap_or("") {
                "wasm" | "png" | "jpg" | "jpeg" | "webp" | "svg" => {
                    "public, max-age=3600, s-maxage=3600"
                }
                _ => "no-cache, must-revalidate",
            };
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_TYPE, mime.parse().unwrap());
            headers.insert(header::CACHE_CONTROL, cache_ctl.parse().unwrap());
            (StatusCode::OK, headers, bytes).into_response()
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

fn mime_for_path(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "wasm" => "application/wasm",
        "json" => "application/json; charset=utf-8",
        "webmanifest" => "application/manifest+json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        _ => "application/octet-stream",
    }
}

/// Fetch the raw signed UNL JSON over bounded HTTPS and validate it parses as JSON.
async fn fetch_unl_json(url: &str) -> Result<String, String> {
    let body = xrpl_overlay::http::fetch_https_body(url, MAX_UNL_BYTES).await?;
    if serde_json::from_str::<serde_json::Value>(&body).is_err() {
        return Err("UNL response is not valid JSON".to_owned());
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_defaults_are_valid() {
        assert_eq!(Network::Mainnet.network_id(), None);
        assert_eq!(Network::Testnet.network_id(), Some(1));
        assert_eq!(Network::Devnet.network_id(), Some(2));
        assert!(hex::decode(Network::Mainnet.publisher_key()).is_ok());
        assert!(hex::decode(Network::Testnet.publisher_key()).is_ok());
        assert!(hex::decode(Network::Devnet.publisher_key()).is_ok());
    }

    #[test]
    fn public_ip_filter_rejects_private_and_loopback() {
        assert!(!is_public_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("192.168.1.5".parse().unwrap()));
        assert!(is_public_ip("54.200.63.177".parse().unwrap()));
    }

    #[test]
    fn pack_binary_frame_prefixes_tag() {
        let frame = pack_binary_frame(BIN_TAG_VALIDATION, &[0xaa, 0xbb]);
        assert_eq!(frame.as_slice(), &[BIN_TAG_VALIDATION, 0xaa, 0xbb]);
    }

    #[test]
    fn extract_client_ip_trusts_cf_header_on_loopback_and_docker_bridge() {
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", "203.0.113.42".parse().unwrap());
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let docker: IpAddr = "172.18.0.1".parse().unwrap();
        let pub_ip: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(
            extract_client_ip(&headers, lo),
            "203.0.113.42".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            extract_client_ip(&headers, docker),
            "203.0.113.42".parse::<IpAddr>().unwrap()
        );
        assert_eq!(extract_client_ip(&headers, pub_ip), pub_ip);
    }

    #[test]
    fn normalize_client_ip_masks_ipv6_to_slash_64() {
        let a: IpAddr = "2001:db8:abcd:0012:1111:2222:3333:4444".parse().unwrap();
        let b: IpAddr = "2001:db8:abcd:0012:ffff:eeee:dddd:cccc".parse().unwrap();
        let expected: IpAddr = "2001:db8:abcd:0012::".parse().unwrap();
        assert_eq!(normalize_client_ip(a), expected);
        assert_eq!(normalize_client_ip(b), expected);
        let v4: IpAddr = "203.0.113.5".parse().unwrap();
        assert_eq!(normalize_client_ip(v4), v4);
    }

    #[test]
    fn origin_allowlist_blocks_third_party_browsers_and_allows_cli() {
        let allowed = vec![
            "https://light.lukejudges.com".to_owned(),
            "https://challenger.lukejudges.com".to_owned(),
        ];
        // No Origin header (CLI / SDK) -> allowed
        assert!(is_origin_allowed(&HeaderMap::new(), &allowed));
        // Allowed browser origin -> allowed
        let mut ok_hdrs = HeaderMap::new();
        ok_hdrs.insert(header::ORIGIN, "https://light.lukejudges.com/".parse().unwrap());
        assert!(is_origin_allowed(&ok_hdrs, &allowed));
        // Foreign website -> blocked
        let mut bad_hdrs = HeaderMap::new();
        bad_hdrs.insert(header::ORIGIN, "https://evil-leech.example".parse().unwrap());
        assert!(!is_origin_allowed(&bad_hdrs, &allowed));
    }

    #[test]
    fn extract_client_ip_uses_rightmost_xff_on_loopback() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "1.2.3.4, 198.51.100.9, 203.0.113.77".parse().unwrap(),
        );
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let pub_ip: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(
            extract_client_ip(&headers, lo),
            "203.0.113.77".parse::<IpAddr>().unwrap()
        );
        assert_eq!(extract_client_ip(&headers, pub_ip), pub_ip);
    }

    #[test]
    fn rate_limit_sweeps_expired_buckets_above_cap() {
        let mut map: HashMap<IpAddr, VecDeque<Instant>> = HashMap::new();
        let start = Instant::now();
        let window = Duration::from_secs(60);
        for i in 0..8193u32 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            assert!(check_rate_limit_at(&mut map, ip, 5, window, start));
        }
        assert_eq!(map.len(), 8193);

        // Advance past window: next call triggers sweep and drops all 8193 stale buckets.
        let later = start + Duration::from_secs(61);
        let fresh_ip: IpAddr = "203.0.113.1".parse().unwrap();
        assert!(check_rate_limit_at(&mut map, fresh_ip, 5, window, later));
        assert_eq!(map.len(), 1);
    }
}
