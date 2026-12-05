//! Stateless, untrusted XRPL peer-to-WebSocket relay for Challenger Light.
//!
//! Connects outbound to public XRPL hubs over `XRPL/2.3` TLS using [`xrpl_overlay::OverlayManager`],
//! fans out raw `TMValidation`, `TMManifest`, and `LedgerHeader` bytes over `/ws`, proxies
//! `TMProofPathRequest` / `TMProofPathResponse` Merkle proof lookups on demand, serves the
//! raw signed UNL JSON at `/unl` (so mobile browsers avoid CORS while still verifying the
//! publisher's signature locally in WASM), and optionally serves the static Challenger Light PWA.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use tokio::net::lookup_host;
use tokio::sync::{broadcast, oneshot, Mutex, Notify, RwLock, Semaphore};
use tower::ServiceExt as _;
use tracing::{debug, info, warn};
use xrpl_codec::sf;
use xrpl_crypto::{Hash256, KeyType, NodePrivateKey, SecretKey};
use xrpl_light_core::LightVerifier;
use xrpl_overlay::{
    OverlayConfig, OverlayEvent, OverlayEventReceiver, OverlayHandle, OverlayManager, PeerId,
    PeerMessage, TMGetLedger, TMLedgerData, TMLedgerInfoType, TMLedgerMapType, TMLedgerType,
    TMProofPathResponse, TMTransaction, TransactionStatus, TransportMode,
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
const PROOF_CACHE_TTL: Duration = Duration::from_secs(25);
const PROOF_CACHE_CAPACITY: usize = 4096;
const MAX_PROOF_NODES: usize = 64;
const MAX_PROOF_BYTES: usize = 128 * 1024;
const MAX_LEDGER_DATA_NODES: usize = 256;
const MAX_LEDGER_DATA_BYTES: usize = 256 * 1024;
const DISCOVERED_PEERS_CAPACITY: usize = 64;
const MAX_UNL_BYTES: usize = 2 * 1024 * 1024;
const UNL_REFRESH_INTERVAL: Duration = Duration::from_secs(300);
const DEDUP_CAPACITY: usize = 8192;
const RECENT_HEADERS_CAPACITY: usize = 32;
const RECENT_VALIDATIONS_CAPACITY: usize = 96;
const MAX_RATE_LIMIT_IPS: usize = 16_384;
const MAX_PER_IP_INFLIGHT_PROOFS: usize = 8;
const MAX_INFLIGHT_SUBMITS: usize = 32;

const HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_UPGRADE_TIMEOUT: Duration = Duration::from_secs(10);
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const WS_PING_INTERVAL: Duration = Duration::from_secs(25);
const WS_CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const WS_MAX_MESSAGE_BYTES: usize = 16 * 1024;
const WS_MAX_FRAME_BYTES: usize = 16 * 1024;
const WS_WRITE_BUFFER_BYTES: usize = 8 * 1024;
const WS_MAX_WRITE_BUFFER_BYTES: usize = 64 * 1024;
const MAX_STATIC_FILE_BYTES: u64 = 16 * 1024 * 1024;
const STATIC_CACHE_MAX_FILES: usize = 64;
const STATIC_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
const QUORUM_HASHES_CAPACITY: usize = 256;

const STATIC_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; manifest-src 'self'; connect-src 'self' https: wss: https://challenger.lukejudges.com https://livenet.xrpl.org https://testnet.xrpl.org; img-src 'self' data: blob: https://light.lukejudges.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' data: https://fonts.gstatic.com; frame-ancestors 'none'; base-uri 'self'";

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
    trust_cf_headers: bool,
    trust_forwarded_for: bool,
}

fn parse_args() -> Result<CliConfig, String> {
    parse_args_from(std::env::args().skip(1))
}

fn parse_args_from<I, S>(iter: I) -> Result<CliConfig, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut listen: SocketAddr = "0.0.0.0:8080".parse().expect("valid default socket addr");
    let mut network = Network::Testnet;
    let mut peers: Vec<String> = Vec::new();
    let mut unl_url: Option<String> = None;
    let mut publisher_key: Option<String> = None;
    let mut static_dir: Option<PathBuf> = None;
    let mut max_clients: usize = 4096;
    let mut max_clients_per_ip: usize = 16;
    let mut max_connects_per_min: usize = 30;
    let mut max_proofs_per_min: usize = 60;
    let mut max_global_proofs_per_min: usize = 12_000;
    let mut max_inflight_proofs: usize = 64;
    let mut max_peers: usize = 6;
    let mut allowed_origins: Vec<String> = Vec::new();
    let mut trust_cf_headers = false;
    let mut trust_forwarded_for = false;

    let mut args = iter.into_iter();
    while let Some(raw_arg) = args.next() {
        let arg = raw_arg.as_ref();
        match arg {
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            "--listen" => {
                let v = args
                    .next()
                    .ok_or("--listen requires host:port")?
                    .as_ref()
                    .to_owned();
                listen = v
                    .parse()
                    .map_err(|e| format!("invalid --listen '{v}': {e}"))?;
            }
            "--network" => {
                let v = args
                    .next()
                    .ok_or("--network requires a value")?
                    .as_ref()
                    .to_owned();
                network = Network::parse(&v)?;
            }
            "--peer" => {
                let v = args
                    .next()
                    .ok_or("--peer requires host:port")?
                    .as_ref()
                    .to_owned();
                peers.push(v);
            }
            "--unl-url" => {
                unl_url = Some(
                    args.next()
                        .ok_or("--unl-url requires a URL")?
                        .as_ref()
                        .to_owned(),
                );
            }
            "--publisher-key" => {
                publisher_key = Some(
                    args.next()
                        .ok_or("--publisher-key requires a hex key")?
                        .as_ref()
                        .to_owned(),
                );
            }
            "--static-dir" => {
                let v = args
                    .next()
                    .ok_or("--static-dir requires a directory")?
                    .as_ref()
                    .to_owned();
                static_dir = Some(PathBuf::from(v));
            }
            "--max-clients" => {
                let v = args
                    .next()
                    .ok_or("--max-clients requires a number")?
                    .as_ref()
                    .to_owned();
                max_clients = v
                    .parse()
                    .map_err(|e| format!("invalid --max-clients '{v}': {e}"))?;
            }
            "--max-clients-per-ip" => {
                let v = args
                    .next()
                    .ok_or("--max-clients-per-ip requires a number")?
                    .as_ref()
                    .to_owned();
                max_clients_per_ip = v
                    .parse()
                    .map_err(|e| format!("invalid --max-clients-per-ip '{v}': {e}"))?;
            }
            "--max-connects-per-min" => {
                let v = args
                    .next()
                    .ok_or("--max-connects-per-min requires a number")?
                    .as_ref()
                    .to_owned();
                max_connects_per_min = v
                    .parse()
                    .map_err(|e| format!("invalid --max-connects-per-min '{v}': {e}"))?;
            }
            "--max-proofs-per-min" => {
                let v = args
                    .next()
                    .ok_or("--max-proofs-per-min requires a number")?
                    .as_ref()
                    .to_owned();
                max_proofs_per_min = v
                    .parse()
                    .map_err(|e| format!("invalid --max-proofs-per-min '{v}': {e}"))?;
            }
            "--max-global-proofs-per-min" => {
                let v = args
                    .next()
                    .ok_or("--max-global-proofs-per-min requires a number")?
                    .as_ref()
                    .to_owned();
                max_global_proofs_per_min = v
                    .parse()
                    .map_err(|e| format!("invalid --max-global-proofs-per-min '{v}': {e}"))?;
            }
            "--max-inflight-proofs" => {
                let v = args
                    .next()
                    .ok_or("--max-inflight-proofs requires a number")?
                    .as_ref()
                    .to_owned();
                max_inflight_proofs = v
                    .parse()
                    .map_err(|e| format!("invalid --max-inflight-proofs '{v}': {e}"))?;
            }
            "--max-peers" => {
                let v = args
                    .next()
                    .ok_or("--max-peers requires a number")?
                    .as_ref()
                    .to_owned();
                max_peers = v
                    .parse()
                    .map_err(|e| format!("invalid --max-peers '{v}': {e}"))?;
            }
            "--allowed-origin" => {
                let v = args
                    .next()
                    .ok_or("--allowed-origin requires an origin URL")?
                    .as_ref()
                    .to_owned();
                allowed_origins.push(v.trim_end_matches('/').to_ascii_lowercase());
            }
            "--trust-cf-headers" => {
                trust_cf_headers = true;
            }
            "--trust-forwarded-for" => {
                trust_forwarded_for = true;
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
        trust_cf_headers,
        trust_forwarded_for,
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
  --max-clients-per-ip <N>          Maximum concurrent WebSocket clients per IP/64 (default: 16)
  --max-connects-per-min <N>        Maximum WebSocket upgrades per IP/64 per minute (default: 30)
  --max-proofs-per-min <N>          Per-IP/64 proof request rate limit (default: 60)
  --max-global-proofs-per-min <N>   Global upstream proof budget per minute (default: 12000)
  --max-inflight-proofs <N>         Maximum global concurrent proof tasks (default: 64)
  --max-peers <N>                   Maximum outbound XRPL peer connections (default: 6)
  --allowed-origin <ORIGIN>         Allowlisted browser Origin for /ws (repeatable)
  --trust-cf-headers                Trust CF-Connecting-IP from loopback/RFC1918 proxies
  --trust-forwarded-for             Trust rightmost untrusted X-Forwarded-For IP from loopback/private proxies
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
    SetMode {
        compact: bool,
    },
    Ping,
}

fn default_map_type() -> String {
    "state".to_owned()
}

#[derive(Clone)]
enum BroadcastItem {
    Text {
        text: Arc<String>,
        skip_in_compact: bool,
    },
    HeaderOrManifest(Arc<Vec<u8>>),
    Validation {
        bytes: Arc<Vec<u8>>,
        surplus: bool,
    },
    Proposal(Arc<Vec<u8>>),
}

fn pack_binary_frame(tag: u8, payload: &[u8]) -> Arc<Vec<u8>> {
    let mut buf = Vec::with_capacity(1 + payload.len());
    buf.push(tag);
    buf.extend_from_slice(payload);
    Arc::new(buf)
}

/// Bounded `O(1)` amortized sliding-window per-IP/48 rate limiter with LRU eviction at 16,384 keys.
struct RateLimitMap {
    buckets: HashMap<IpAddr, (VecDeque<Instant>, u64)>,
    lru: VecDeque<(IpAddr, u64)>,
    seq: u64,
    last_sweep: Option<Instant>,
}

impl RateLimitMap {
    fn new() -> Self {
        Self {
            buckets: HashMap::new(),
            lru: VecDeque::new(),
            seq: 0,
            last_sweep: None,
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.buckets.len()
    }

    fn compact_lru(&mut self) {
        self.lru
            .retain(|(k, s)| self.buckets.get(k).is_some_and(|(_, cur)| cur == s));
    }

    fn evict_lru_one(&mut self) -> bool {
        while let Some((candidate, cand_seq)) = self.lru.pop_front() {
            if self
                .buckets
                .get(&candidate)
                .is_some_and(|(_, cur)| *cur == cand_seq)
            {
                self.buckets.remove(&candidate);
                return true;
            }
        }
        false
    }

    fn check_at(&mut self, raw_ip: IpAddr, max: usize, window: Duration, now: Instant) -> bool {
        let ip = normalize_client_ip(raw_ip);
        let cutoff = now.checked_sub(window).unwrap_or(now);

        if !self.buckets.contains_key(&ip) && self.buckets.len() >= MAX_RATE_LIMIT_IPS {
            // 1. Reclaim expired entries from the LRU head in bounded O(1) work.
            let mut probes = 0usize;
            while probes < 32 && self.buckets.len() >= MAX_RATE_LIMIT_IPS {
                let Some(&(candidate, cand_seq)) = self.lru.front() else {
                    break;
                };
                let is_live_head = self
                    .buckets
                    .get(&candidate)
                    .is_some_and(|(_, cur)| *cur == cand_seq);
                if !is_live_head {
                    self.lru.pop_front();
                    continue;
                }
                probes += 1;
                let remove_it = match self.buckets.get_mut(&candidate) {
                    Some((q, _)) => {
                        while q.front().is_some_and(|&t| t < cutoff) {
                            q.pop_front();
                        }
                        q.is_empty()
                    }
                    None => true,
                };
                if remove_it {
                    self.lru.pop_front();
                    self.buckets.remove(&candidate);
                } else {
                    break;
                }
            }

            // 2. At most one full sweep every 10s if probed head entries were still active.
            if self.buckets.len() >= MAX_RATE_LIMIT_IPS
                && self
                    .last_sweep
                    .is_none_or(|prev| now.duration_since(prev) >= Duration::from_secs(10))
            {
                self.last_sweep = Some(now);
                self.buckets.retain(|_, (q, _)| {
                    while q.front().is_some_and(|&t| t < cutoff) {
                        q.pop_front();
                    }
                    !q.is_empty()
                });
                self.compact_lru();
            }

            // 3. Evict LRU entries instead of refusing new legitimate IPs when at cap.
            while self.buckets.len() >= MAX_RATE_LIMIT_IPS {
                if !self.evict_lru_one() {
                    break;
                }
            }
        } else if self.buckets.len() >= MAX_RATE_LIMIT_IPS / 2
            && self
                .last_sweep
                .is_none_or(|prev| now.duration_since(prev) >= Duration::from_secs(10))
        {
            self.last_sweep = Some(now);
            self.buckets.retain(|_, (q, _)| {
                while q.front().is_some_and(|&t| t < cutoff) {
                    q.pop_front();
                }
                !q.is_empty()
            });
            self.compact_lru();
        }

        if self.lru.len() > MAX_RATE_LIMIT_IPS * 4 {
            self.compact_lru();
        }

        self.seq = self.seq.wrapping_add(1);
        let touch_seq = self.seq;
        let is_new = !self.buckets.contains_key(&ip);
        let (bucket, last_seq) = self
            .buckets
            .entry(ip)
            .or_insert_with(|| (VecDeque::new(), touch_seq));
        *last_seq = touch_seq;
        self.lru.push_back((ip, touch_seq));

        while bucket.front().is_some_and(|&t| t < cutoff) {
            bucket.pop_front();
        }
        if bucket.len() >= max {
            if is_new && bucket.is_empty() {
                self.buckets.remove(&ip);
            }
            return false;
        }
        bucket.push_back(now);
        true
    }
}

struct BoundedTtlMap<K, V> {
    map: HashMap<K, (Instant, V)>,
    order: VecDeque<K>,
    max_entries: usize,
}

impl<K: Eq + std::hash::Hash + Clone, V> BoundedTtlMap<K, V> {
    fn new(max_entries: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }

    fn get(&self, key: &K, ttl: Duration) -> Option<&V> {
        let (ts, val) = self.map.get(key)?;
        if ts.elapsed() <= ttl {
            Some(val)
        } else {
            None
        }
    }

    fn contains_fresh(&self, key: &K, ttl: Duration, now: Instant) -> bool {
        self.map
            .get(key)
            .is_some_and(|(ts, _)| now.duration_since(*ts) < ttl)
    }

    fn insert(&mut self, key: K, val: V, ttl: Duration, now: Instant) {
        if !self.map.contains_key(&key) && self.map.len() >= self.max_entries {
            self.map.retain(|_, (ts, _)| now.duration_since(*ts) <= ttl);
            self.order.retain(|k| self.map.contains_key(k));
            while self.map.len() >= self.max_entries {
                let Some(oldest) = self.order.pop_front() else {
                    break;
                };
                self.map.remove(&oldest);
            }
        }
        if self.map.insert(key.clone(), (now, val)).is_none() {
            self.order.push_back(key);
        }
        if self.order.len() > self.max_entries.saturating_mul(2) {
            self.order.retain(|k| self.map.contains_key(k));
        }
    }
}

#[derive(Clone)]
struct CachedStaticFile {
    bytes: Arc<[u8]>,
    mtime: Option<std::time::SystemTime>,
    len: u64,
    etag: String,
    mime: &'static str,
}

type ProofKey = (Hash256, Hash256, TMLedgerMapType);
type CachedHeader = (Hash256, u32, Arc<Vec<u8>>);
type CachedValidation = ((Hash256, String), Arc<Vec<u8>>);

struct AppState {
    config: CliConfig,
    canonical_static_dir: Option<PathBuf>,
    static_cache: RwLock<HashMap<PathBuf, CachedStaticFile>>,
    overlay: OverlayHandle,
    broadcast_tx: broadcast::Sender<BroadcastItem>,
    pending_proofs: Mutex<HashMap<ProofKey, Vec<oneshot::Sender<TMProofPathResponse>>>>,
    cookie_to_proof: Mutex<HashMap<u32, (ProofKey, bool)>>,
    next_cookie: AtomicU64,
    cookie_secret: u32,
    proof_cache: RwLock<BoundedTtlMap<ProofKey, TMProofPathResponse>>,
    proof_neg_cache: RwLock<BoundedTtlMap<ProofKey, String>>,
    recent_tx_hashes: Mutex<BoundedTtlMap<Hash256, ()>>,
    banned_ips: Mutex<HashMap<IpAddr, Instant>>,
    proof_rr: AtomicUsize,
    discovered_peers: Mutex<VecDeque<SocketAddr>>,
    cached_unl: RwLock<Option<String>>,
    edge_verifier: RwLock<LightVerifier>,
    quorum_hashes: RwLock<HashSet<[u8; 32]>>,
    quorum_hash_order: Mutex<VecDeque<[u8; 32]>>,
    recent_headers: RwLock<VecDeque<CachedHeader>>,
    recent_validations: RwLock<VecDeque<CachedValidation>>,
    latest_ledger_seq: AtomicU64,
    active_clients: AtomicUsize,
    compact_clients: AtomicUsize,
    active_per_ip: std::sync::Mutex<HashMap<IpAddr, usize>>,
    validations_relayed: AtomicU64,
    proposals_relayed: AtomicU64,
    non_unl_filtered: AtomicU64,
    proofs_served: AtomicU64,
    submits_relayed: AtomicU64,
    lagged_drops: AtomicU64,
    proof_cache_hits: AtomicU64,
    proof_coalesced: AtomicU64,
    rejected_connections: AtomicU64,
    rate_limited_requests: AtomicU64,
    rate_limits: Mutex<RateLimitMap>,
    submit_rate_limits: Mutex<RateLimitMap>,
    connect_rate_limits: Mutex<RateLimitMap>,
    global_proof_window: Mutex<VecDeque<Instant>>,
    inflight_upstream: Arc<Semaphore>,
    inflight_submit: Arc<Semaphore>,
    inflight_per_ip: std::sync::Mutex<HashMap<IpAddr, usize>>,
    started_at: Instant,
}

struct PerIpInflightGuard {
    state: Arc<AppState>,
    ip: IpAddr,
}

impl Drop for PerIpInflightGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.state.inflight_per_ip.lock() {
            if let Some(count) = map.get_mut(&self.ip) {
                if *count <= 1 {
                    map.remove(&self.ip);
                } else {
                    *count -= 1;
                }
            }
        }
    }
}

impl AppState {
    fn next_unpredictable_cookie(&self) -> u32 {
        let mut rnd_bytes = [0u8; 4];
        let _ = openssl::rand::rand_bytes(&mut rnd_bytes);
        let rnd = u32::from_ne_bytes(rnd_bytes);
        let seq = self.next_cookie.fetch_add(1, Ordering::Relaxed) as u32;
        let mixed = rnd ^ seq.wrapping_mul(0x9e37_79b9) ^ self.cookie_secret;
        if mixed == 0 {
            1
        } else {
            mixed
        }
    }

    fn try_acquire_per_ip_inflight(self: &Arc<Self>, raw_ip: IpAddr) -> Option<PerIpInflightGuard> {
        let ip = normalize_client_ip(raw_ip);
        let cap = MAX_PER_IP_INFLIGHT_PROOFS.min(self.config.max_inflight_proofs.max(1));
        let mut map = self.inflight_per_ip.lock().ok()?;
        let count = map.entry(ip).or_insert(0);
        if *count >= cap {
            return None;
        }
        *count += 1;
        Some(PerIpInflightGuard {
            state: Arc::clone(self),
            ip,
        })
    }

    async fn check_per_ip_proof_rate_limit(&self, ip: IpAddr) -> bool {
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
        true
    }

    async fn try_charge_global_proof_budget(&self) -> bool {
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

    async fn is_ip_banned(&self, raw_ip: IpAddr) -> bool {
        let ip = normalize_client_ip(raw_ip);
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

    async fn ban_ip(&self, raw_ip: IpAddr, duration: Duration) {
        let ip = normalize_client_ip(raw_ip);
        let mut guard = self.banned_ips.lock().await;
        let now = Instant::now();
        if guard.len() >= MAX_RATE_LIMIT_IPS {
            guard.retain(|_, &mut until| until > now);
            if guard.len() >= MAX_RATE_LIMIT_IPS && !guard.contains_key(&ip) {
                return;
            }
        }
        guard.insert(ip, now + duration);
    }

    async fn get_neg_cached_proof(&self, key: &ProofKey) -> Option<String> {
        self.proof_neg_cache
            .read()
            .await
            .get(key, Duration::from_secs(20))
            .cloned()
    }

    async fn put_neg_cached_proof(&self, key: ProofKey, err: String) {
        self.proof_neg_cache.write().await.insert(
            key,
            err,
            Duration::from_secs(20),
            Instant::now(),
        );
    }

    async fn record_tx_if_new(&self, hash: Hash256) -> bool {
        let mut guard = self.recent_tx_hashes.lock().await;
        let now = Instant::now();
        let ttl = Duration::from_secs(60);
        if guard.contains_fresh(&hash, ttl, now) {
            return false;
        }
        guard.insert(hash, (), ttl, now);
        true
    }

    async fn record_quorum_hash(&self, hash: [u8; 32]) {
        let mut set = self.quorum_hashes.write().await;
        if !set.insert(hash) {
            return;
        }
        let mut order = self.quorum_hash_order.lock().await;
        if order.len() >= QUORUM_HASHES_CAPACITY {
            if let Some(old) = order.pop_front() {
                set.remove(&old);
            }
        }
        order.push_back(hash);
    }

    async fn is_quorum_hash(&self, hash: &[u8; 32]) -> bool {
        self.quorum_hashes.read().await.contains(hash)
    }

    /// Records a quorum-validated ledger header and advances `latest_ledger_seq`.
    async fn record_quorum_header(&self, hash: Hash256, seq: u32, frame: Arc<Vec<u8>>) {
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

    /// Records a verified UNL validation, deduplicated by `(ledger_hash, signing_pub_key)`.
    async fn record_validation(
        &self,
        ledger_hash: Hash256,
        signing_pub_key: String,
        frame: Arc<Vec<u8>>,
    ) {
        let mut guard = self.recent_validations.write().await;
        if guard
            .iter()
            .any(|((lh, pk), _)| *lh == ledger_hash && *pk == signing_pub_key)
        {
            return;
        }
        if guard.len() >= RECENT_VALIDATIONS_CAPACITY {
            guard.pop_front();
        }
        guard.push_back(((ledger_hash, signing_pub_key), frame));
    }

    async fn get_cached_header_raw(&self, hash: &Hash256) -> Option<Vec<u8>> {
        let guard = self.recent_headers.read().await;
        guard
            .iter()
            .find(|(h, _, _)| h == hash)
            .map(|(_, _, frame)| frame[1..].to_vec())
    }

    async fn get_cached_proof(&self, key: &ProofKey) -> Option<TMProofPathResponse> {
        self.proof_cache
            .read()
            .await
            .get(key, PROOF_CACHE_TTL)
            .cloned()
    }

    async fn put_cached_proof(&self, key: ProofKey, resp: TMProofPathResponse) {
        self.proof_cache
            .write()
            .await
            .insert(key, resp, PROOF_CACHE_TTL, Instant::now());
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
    map: &Mutex<RateLimitMap>,
    ip: IpAddr,
    max: usize,
    window: Duration,
) -> bool {
    map.lock().await.check_at(ip, max, window, Instant::now())
}

fn should_request_header(requested: &mut HashMap<Hash256, Instant>, hash: Hash256) -> bool {
    const COOLDOWN: Duration = Duration::from_secs(2);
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
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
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
        trust_cf_headers = config.trust_cf_headers,
        trust_forwarded_for = config.trust_forwarded_for,
        max_clients_per_ip = config.max_clients_per_ip,
        max_global_proofs_per_min = config.max_global_proofs_per_min,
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
    let edge_verifier =
        LightVerifier::new(&config.publisher_key).expect("invalid pinned UNL publisher key");

    let mut secret_bytes = [0u8; 4];
    let _ = openssl::rand::rand_bytes(&mut secret_bytes);
    let cookie_secret = u32::from_ne_bytes(secret_bytes);

    let canonical_static_dir = match &config.static_dir {
        Some(dir) => match tokio::fs::canonicalize(dir).await {
            Ok(canon) => Some(canon),
            Err(e) => {
                warn!(dir = %dir.display(), error = %e, "failed to canonicalize --static-dir");
                None
            }
        },
        None => None,
    };

    let state = Arc::new(AppState {
        config: config.clone(),
        canonical_static_dir,
        static_cache: RwLock::new(HashMap::new()),
        overlay: overlay.clone(),
        broadcast_tx,
        pending_proofs: Mutex::new(HashMap::new()),
        cookie_to_proof: Mutex::new(HashMap::new()),
        next_cookie: AtomicU64::new(1),
        cookie_secret,
        proof_cache: RwLock::new(BoundedTtlMap::new(PROOF_CACHE_CAPACITY)),
        proof_neg_cache: RwLock::new(BoundedTtlMap::new(PROOF_CACHE_CAPACITY)),
        recent_tx_hashes: Mutex::new(BoundedTtlMap::new(PROOF_CACHE_CAPACITY)),
        banned_ips: Mutex::new(HashMap::new()),
        proof_rr: AtomicUsize::new(0),
        discovered_peers: Mutex::new(VecDeque::with_capacity(DISCOVERED_PEERS_CAPACITY)),
        cached_unl: RwLock::new(None),
        edge_verifier: RwLock::new(edge_verifier),
        quorum_hashes: RwLock::new(HashSet::with_capacity(QUORUM_HASHES_CAPACITY)),
        quorum_hash_order: Mutex::new(VecDeque::with_capacity(QUORUM_HASHES_CAPACITY)),
        recent_headers: RwLock::new(VecDeque::with_capacity(RECENT_HEADERS_CAPACITY)),
        recent_validations: RwLock::new(VecDeque::with_capacity(RECENT_VALIDATIONS_CAPACITY)),
        latest_ledger_seq: AtomicU64::new(0),
        active_clients: AtomicUsize::new(0),
        compact_clients: AtomicUsize::new(0),
        active_per_ip: std::sync::Mutex::new(HashMap::new()),
        validations_relayed: AtomicU64::new(0),
        proposals_relayed: AtomicU64::new(0),
        non_unl_filtered: AtomicU64::new(0),
        proofs_served: AtomicU64::new(0),
        submits_relayed: AtomicU64::new(0),
        lagged_drops: AtomicU64::new(0),
        proof_cache_hits: AtomicU64::new(0),
        proof_coalesced: AtomicU64::new(0),
        rejected_connections: AtomicU64::new(0),
        rate_limited_requests: AtomicU64::new(0),
        rate_limits: Mutex::new(RateLimitMap::new()),
        submit_rate_limits: Mutex::new(RateLimitMap::new()),
        connect_rate_limits: Mutex::new(RateLimitMap::new()),
        global_proof_window: Mutex::new(VecDeque::new()),
        inflight_upstream: Arc::new(Semaphore::new(config.max_inflight_proofs.max(1))),
        inflight_submit: Arc::new(Semaphore::new(MAX_INFLIGHT_SUBMITS)),
        inflight_per_ip: std::sync::Mutex::new(HashMap::new()),
        started_at: Instant::now(),
    });

    // Background UNL fetcher (ONLY caches signed JSON AFTER edge_verifier.ingest_unl succeeds).
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                let mut hydrated = st.cached_unl.read().await.is_some();
                match fetch_unl_json(&st.config.unl_url).await {
                    Ok(body) => {
                        let now_re = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs()
                            .saturating_sub(946_684_800) as u32;
                        match st.edge_verifier.write().await.ingest_unl(&body, now_re) {
                            Ok(sum) => {
                                info!(
                                    seq = sum.sequence,
                                    validators = sum.validator_count,
                                    quorum = sum.quorum_required,
                                    "hydrated edge UNL filter"
                                );
                                *st.cached_unl.write().await = Some(body);
                                hydrated = true;
                            }
                            Err(e) => {
                                warn!(
                                    error = %e,
                                    url = %st.config.unl_url,
                                    "rejected invalid UNL document; preserving previous cached_unl"
                                );
                            }
                        }
                    }
                    Err(e) => warn!(error = %e, url = %st.config.unl_url, "failed to fetch UNL"),
                }
                let delay = if hydrated {
                    UNL_REFRESH_INTERVAL
                } else {
                    Duration::from_secs(3)
                };
                tokio::time::sleep(delay).await;
            }
        });
    }

    // Debounced 5s active-clients broadcaster (prevents O(N^2) connect/disconnect storms).
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut last_sent: usize = usize::MAX;
            let mut tick = tokio::time::interval(Duration::from_secs(5));
            loop {
                tick.tick().await;
                let cur = st.active_clients.load(Ordering::Relaxed);
                if cur != last_sent {
                    last_sent = cur;
                    if let Ok(json) = serde_json::to_string(&ServerMsg::Clients { active: cur }) {
                        let _ = st.broadcast_tx.send(BroadcastItem::Text {
                            text: Arc::new(json),
                            skip_in_compact: true,
                        });
                    }
                }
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
        .route("/ready", get(ready_handler))
        .route("/metrics", get(metrics_handler))
        .route("/unl", get(unl_handler))
        .fallback(get(static_handler))
        .with_state(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .expect("failed to bind HTTP/WS listener");
    info!(addr = %config.listen, "relay listening");

    let tcp_conn_sem = Arc::new(Semaphore::new(
        config.max_clients.saturating_mul(2).max(256),
    ));

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        let (tcp_stream, remote_addr) = tokio::select! {
            _ = &mut shutdown => {
                info!("stopping HTTP/WS listener and shutting down overlay");
                break;
            }
            accept_res = listener.accept() => match accept_res {
                Ok(conn) => conn,
                Err(e) => {
                    warn!(error = %e, "tcp accept error");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            }
        };
        let Ok(tcp_permit) = Arc::clone(&tcp_conn_sem).try_acquire_owned() else {
            state.rejected_connections.fetch_add(1, Ordering::Relaxed);
            drop(tcp_stream);
            continue;
        };
        let _ = tcp_stream.set_nodelay(true);
        let app_clone = app.clone();
        tokio::spawn(async move {
            let _tcp_permit = tcp_permit;
            let io = TokioIo::new(tcp_stream);
            let upgrade_started = Arc::new(Notify::new());
            let upgrade_signal = Arc::clone(&upgrade_started);

            let svc = hyper::service::service_fn(
                move |mut req: axum::http::Request<hyper::body::Incoming>| {
                    if req.headers().contains_key(header::UPGRADE) {
                        upgrade_signal.notify_one();
                    }
                    let router = app_clone.clone();
                    req.extensions_mut().insert(ConnectInfo(remote_addr));
                    async move { router.oneshot(req.map(Body::new)).await }
                },
            );

            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(HTTP_HEADER_TIMEOUT)
                .max_buf_size(32 * 1024);

            let conn = builder.serve_connection(io, svc).with_upgrades();
            let upgrade_deadline = async move {
                upgrade_started.notified().await;
                tokio::time::sleep(HTTP_UPGRADE_TIMEOUT).await;
            };

            tokio::select! {
                _ = conn => {}
                _ = upgrade_deadline => {
                    debug!(%remote_addr, "HTTP/WS upgrade handshake timed out after 10s");
                }
            }
        });
    }

    drop(listener);
    overlay.shutdown().await;
    info!("xrpl-light-relay shutdown complete");
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            info!("received SIGINT, initiating graceful shutdown");
        }
        _ = terminate => {
            info!("received SIGTERM, initiating graceful shutdown");
        }
    }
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

            // 2. Top up remaining slots from mtENDPOINTS-discovered public peers.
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

fn check_proof_response_bounds(resp: &TMProofPathResponse) -> bool {
    if resp.path.len() > MAX_PROOF_NODES {
        return false;
    }
    let total_bytes = resp
        .ledger_header
        .as_ref()
        .map_or(0, Vec::len)
        .saturating_add(resp.path.iter().map(Vec::len).sum::<usize>());
    total_bytes <= MAX_PROOF_BYTES
}

async fn verify_proof_for_cache(state: &AppState, resp: &TMProofPathResponse) -> Option<bool> {
    let ev = state.edge_verifier.read().await;
    let lh = resp.ledger_hash.as_bytes();
    if !ev.is_quorum_validated(lh) {
        return None;
    }
    let verified = match resp.map_type {
        TMLedgerMapType::LmAccountState => ev
            .verify_state_proof_bytes(
                lh,
                resp.ledger_header.as_deref(),
                resp.key.as_bytes(),
                &resp.path,
            )
            .is_ok(),
        TMLedgerMapType::LmTransaction => ev
            .verify_tx_proof_bytes(
                lh,
                resp.ledger_header.as_deref(),
                resp.key.as_bytes(),
                &resp.path,
            )
            .is_ok(),
    };
    Some(verified)
}

async fn run_overlay_loop(state: Arc<AppState>, mut event_rx: OverlayEventReceiver) {
    let mut seen_validations: VecDeque<Hash256> = VecDeque::with_capacity(DEDUP_CAPACITY);
    let mut seen_set: HashSet<Hash256> = HashSet::with_capacity(DEDUP_CAPACITY);
    let mut requested_headers: HashMap<Hash256, Instant> = HashMap::new();
    let mut received_headers: VecDeque<Hash256> = VecDeque::with_capacity(256);
    let mut received_header_set: HashSet<Hash256> = HashSet::with_capacity(256);
    let mut unvalidated_header_frames: HashMap<Hash256, (u32, Arc<Vec<u8>>)> = HashMap::new();
    let mut unvalidated_header_order: VecDeque<Hash256> = VecDeque::new();
    let mut header_peer_cursor: usize = 0;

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
                    if state.active_clients.load(Ordering::Relaxed)
                        <= state.compact_clients.load(Ordering::Relaxed)
                    {
                        continue;
                    }
                    if prop.node_pub_key.len() <= u8::MAX as usize
                        && prop.signature.len() <= u16::MAX as usize
                    {
                        let total_len = 75 + prop.node_pub_key.len() + prop.signature.len();
                        if total_len > 1024 {
                            continue;
                        }
                        let mut payload = Vec::with_capacity(total_len);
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
                            let allow_prop = {
                                let mut ev = state.edge_verifier.write().await;
                                if ev.unl_count() == 0 {
                                    false
                                } else {
                                    match ev.verify_proposal_bytes(&payload) {
                                        Ok(r) => r.valid_sig && r.in_unl,
                                        Err(_) => false,
                                    }
                                }
                            };
                            if !allow_prop {
                                state.non_unl_filtered.fetch_add(1, Ordering::Relaxed);
                            } else {
                                state.proposals_relayed.fetch_add(1, Ordering::Relaxed);
                                let _ = state
                                    .broadcast_tx
                                    .send(BroadcastItem::Proposal(pack_binary_frame(0x04, &payload)));
                            }
                        }
                    }
                }
                PeerMessage::Validation(val) => {
                    if val.validation.len() > 2048 {
                        state.non_unl_filtered.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let key = val.key();
                    if seen_set.insert(key) {
                        if seen_validations.len() >= DEDUP_CAPACITY {
                            if let Some(old) = seen_validations.pop_front() {
                                seen_set.remove(&old);
                            }
                        }
                        seen_validations.push_back(key);

                        let verdict = {
                            let mut ev = state.edge_verifier.write().await;
                            if ev.unl_count() == 0 {
                                None
                            } else {
                                match ev.verify_validation_bytes(&val.validation) {
                                    Ok(r) if r.valid_sig && r.on_unl => {
                                        let is_surplus = r.quorum_required > 0
                                            && r.quorum_count > r.quorum_required + 2;
                                        let verified_hdr_seq = if r.quorum_met {
                                            let mut lh_arr = [0u8; 32];
                                            if hex::decode_to_slice(&r.ledger_hash, &mut lh_arr)
                                                .is_ok()
                                            {
                                                ev.header_by_hash(&lh_arr).map(|h| h.ledger_seq)
                                            } else {
                                                None
                                            }
                                        } else {
                                            None
                                        };
                                        Some((
                                            r.ledger_hash,
                                            r.signing_key,
                                            r.quorum_met,
                                            is_surplus,
                                            verified_hdr_seq,
                                        ))
                                    }
                                    _ => None,
                                }
                            }
                        };

                        let Some((lh_hex, signing_key_hex, quorum_met, surplus, verified_hdr_seq)) =
                            verdict
                        else {
                            state.non_unl_filtered.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };

                        let mut lh_bytes = [0u8; 32];
                        if hex::decode_to_slice(&lh_hex, &mut lh_bytes).is_err() {
                            continue;
                        }
                        let lh = Hash256(lh_bytes);

                        if quorum_met {
                            state.record_quorum_hash(lh_bytes).await;
                            if let Some((seq, hdr_frame)) = unvalidated_header_frames.remove(&lh) {
                                state.record_quorum_header(lh, seq, hdr_frame).await;
                            } else if let Some(seq) = verified_hdr_seq {
                                state
                                    .latest_ledger_seq
                                    .fetch_max(u64::from(seq), Ordering::Relaxed);
                            }
                        }

                        if !received_header_set.contains(&lh)
                            && should_request_header(&mut requested_headers, lh)
                        {
                            request_ledger_header_fanout(
                                &state.overlay,
                                peer_id,
                                lh,
                                &mut header_peer_cursor,
                            )
                            .await;
                        }

                        state.validations_relayed.fetch_add(1, Ordering::Relaxed);
                        let frame = pack_binary_frame(BIN_TAG_VALIDATION, &val.validation);
                        state
                            .record_validation(lh, signing_key_hex, Arc::clone(&frame))
                            .await;
                        let _ = state.broadcast_tx.send(BroadcastItem::Validation {
                            bytes: frame,
                            surplus,
                        });
                    }
                }
                PeerMessage::Manifests(manifests) => {
                    for m in manifests.list {
                        let accepted = {
                            let mut ev = state.edge_verifier.write().await;
                            ev.unl_count() > 0 && ev.ingest_manifest_bytes(&m.stobject)
                        };
                        if accepted {
                            let frame = pack_binary_frame(BIN_TAG_MANIFEST, &m.stobject);
                            let _ = state
                                .broadcast_tx
                                .send(BroadcastItem::HeaderOrManifest(frame));
                        } else {
                            state.non_unl_filtered.fetch_add(1, Ordering::Relaxed);
                        }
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
                                let hdr_verdict = state
                                    .edge_verifier
                                    .write()
                                    .await
                                    .verify_ledger_header_bytes(raw_118);
                                let Ok(hr) = hdr_verdict else {
                                    continue;
                                };
                                let hash = Hash256(header.hash);
                                requested_headers.remove(&hash);
                                if received_header_set.insert(hash) {
                                    if received_headers.len() >= 256 {
                                        if let Some(old) = received_headers.pop_front() {
                                            received_header_set.remove(&old);
                                        }
                                    }
                                    received_headers.push_back(hash);
                                }
                                let frame = pack_binary_frame(BIN_TAG_LEDGER_HEADER, raw_118);
                                if hr.quorum_validated {
                                    state.record_quorum_hash(header.hash).await;
                                    unvalidated_header_frames.remove(&hash);
                                    state
                                        .record_quorum_header(
                                            hash,
                                            header.ledger_seq,
                                            Arc::clone(&frame),
                                        )
                                        .await;
                                } else {
                                    if unvalidated_header_order.len() >= 128 {
                                        unvalidated_header_order
                                            .retain(|h| unvalidated_header_frames.contains_key(h));
                                    }
                                    while unvalidated_header_frames.len() >= 64 {
                                        let Some(old) = unvalidated_header_order.pop_front() else {
                                            unvalidated_header_frames.clear();
                                            break;
                                        };
                                        unvalidated_header_frames.remove(&old);
                                    }
                                    if unvalidated_header_frames
                                        .insert(hash, (header.ledger_seq, Arc::clone(&frame)))
                                        .is_none()
                                    {
                                        unvalidated_header_order.push_back(hash);
                                    }
                                }
                                let _ = state
                                    .broadcast_tx
                                    .send(BroadcastItem::HeaderOrManifest(frame));
                            }
                        }
                    } else if matches!(
                        data.info_type,
                        TMLedgerInfoType::LiAsNode | TMLedgerInfoType::LiTxNode
                    ) {
                        if data.nodes.len() > MAX_LEDGER_DATA_NODES {
                            continue;
                        }
                        let raw_bytes: usize = data.nodes.iter().map(|n| n.nodedata.len()).sum();
                        if raw_bytes > MAX_LEDGER_DATA_BYTES {
                            continue;
                        }
                        if let Some(cookie64) = data.request_cookie {
                            let cookie = cookie64 as u32;
                            if u64::from(cookie) != u64::from(cookie64) {
                                continue;
                            }
                            let entry = state.cookie_to_proof.lock().await.get(&cookie).copied();
                            if let Some((proof_key, has_fallback)) = entry {
                                if !state.pending_proofs.lock().await.contains_key(&proof_key) {
                                    state.cookie_to_proof.lock().await.remove(&cookie);
                                    continue;
                                }
                                let mut resp = ledger_data_to_proof_response(proof_key, data);
                                if resp.ledger_header.is_none() {
                                    resp.ledger_header =
                                        state.get_cached_header_raw(&proof_key.0).await;
                                }
                                if !check_proof_response_bounds(&resp) {
                                    continue;
                                }
                                let cache_verdict = if resp.error.is_some() {
                                    None
                                } else {
                                    verify_proof_for_cache(&state, &resp).await
                                };
                                let is_corrupt = cache_verdict == Some(false);
                                let is_usable =
                                    resp.error.is_none() && !resp.path.is_empty() && !is_corrupt;
                                if !is_usable && has_fallback {
                                    continue;
                                }
                                if is_corrupt {
                                    continue;
                                }
                                state.cookie_to_proof.lock().await.remove(&cookie);
                                if is_usable && cache_verdict == Some(true) {
                                    state.put_cached_proof(proof_key, resp.clone()).await;
                                } else if let Some(peer_err) = resp.error.as_ref() {
                                    let err_str = format!("{peer_err:?}");
                                    if !is_transient_proof_error(&err_str) {
                                        state.put_neg_cached_proof(proof_key, err_str).await;
                                    }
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
                        if !received_header_set.contains(&lh)
                            && should_request_header(&mut requested_headers, lh)
                        {
                            request_ledger_header_fanout(
                                &state.overlay,
                                peer_id,
                                lh,
                                &mut header_peer_cursor,
                            )
                            .await;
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

async fn request_ledger_header_fanout(
    overlay: &OverlayHandle,
    preferred: PeerId,
    ledger_hash: Hash256,
    cursor: &mut usize,
) {
    const FANOUT: usize = 3;
    let peers = overlay.peers().await;
    if peers.is_empty() {
        request_ledger_header(overlay, preferred, ledger_hash).await;
        return;
    }
    let mut targets: Vec<PeerId> = Vec::with_capacity(FANOUT);
    let len = peers.len();
    let start = *cursor % len;
    *cursor = cursor.wrapping_add(1);
    for i in 0..len {
        let id = peers[(start + i) % len].id;
        if targets.len() < FANOUT && !targets.contains(&id) {
            targets.push(id);
        }
        if targets.len() >= FANOUT {
            break;
        }
    }
    if targets.len() < FANOUT && !targets.contains(&preferred) {
        targets.push(preferred);
    }
    for peer_id in targets {
        request_ledger_header(overlay, peer_id, ledger_hash).await;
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
        let _ = state.broadcast_tx.send(BroadcastItem::Text {
            text: Arc::new(json),
            skip_in_compact: true,
        });
    }
}

async fn health_handler(State(state): State<Arc<AppState>>) -> Response {
    let peers = state.overlay.peers().await;
    let latest = state.latest_ledger_seq.load(Ordering::Relaxed);
    let discovered = state.discovered_peers.lock().await.len();
    let unique_ips = state
        .active_per_ip
        .lock()
        .map(|m| m.len())
        .unwrap_or(0);
    let (unl_validators, quorum_required) = {
        let ev = state.edge_verifier.read().await;
        (ev.unl_count(), ev.quorum_required())
    };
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
        "peers_connected": peers.len(),
        "discovered_peers": discovered,
        "unl_validators": unl_validators,
        "quorum_required": quorum_required,
        "clients": state.active_clients.load(Ordering::Relaxed),
        "compact_clients": state.compact_clients.load(Ordering::Relaxed),
        "unique_client_ips": unique_ips,
        "max_clients": state.config.max_clients,
        "max_clients_per_ip": state.config.max_clients_per_ip,
        "validations_relayed": state.validations_relayed.load(Ordering::Relaxed),
        "proposals_relayed": state.proposals_relayed.load(Ordering::Relaxed),
        "non_unl_filtered": state.non_unl_filtered.load(Ordering::Relaxed),
        "proofs_served": state.proofs_served.load(Ordering::Relaxed),
        "submits_relayed": state.submits_relayed.load(Ordering::Relaxed),
        "lagged_drops": state.lagged_drops.load(Ordering::Relaxed),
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
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    (StatusCode::OK, headers, body.to_string()).into_response()
}

async fn ready_handler(State(state): State<Arc<AppState>>) -> Response {
    let peers = state.overlay.peers().await.len();
    let unl_cached = state.cached_unl.read().await.is_some();
    let ready = peers > 0 && unl_cached;
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let body = serde_json::json!({
        "ready": ready,
        "peers": peers,
        "unl_cached": unl_cached,
    });
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    (status, headers, body.to_string()).into_response()
}

async fn metrics_handler(
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AppState>>,
) -> Response {
    let client_ip = extract_client_ip(
        &headers,
        addr.ip(),
        state.config.trust_cf_headers,
        state.config.trust_forwarded_for,
    );
    if !is_trusted_proxy_ip(client_ip) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let peers = state.overlay.peers().await.len();
    let clients = state.active_clients.load(Ordering::Relaxed);
    let compact_clients = state.compact_clients.load(Ordering::Relaxed);
    let proofs_total = state.proofs_served.load(Ordering::Relaxed);
    let submits_total = state.submits_relayed.load(Ordering::Relaxed);
    let lagged_drops_total = state.lagged_drops.load(Ordering::Relaxed);
    let latest_ledger_seq = state.latest_ledger_seq.load(Ordering::Relaxed);

    let body = format!(
        "\
# HELP challenger_relay_clients Active WebSocket clients connected to the relay.\n\
# TYPE challenger_relay_clients gauge\n\
challenger_relay_clients {clients}\n\
# HELP challenger_relay_compact_clients Active WebSocket clients in compact broadcast mode.\n\
# TYPE challenger_relay_compact_clients gauge\n\
challenger_relay_compact_clients {compact_clients}\n\
# HELP challenger_relay_peers Active outbound XRPL overlay peers.\n\
# TYPE challenger_relay_peers gauge\n\
challenger_relay_peers {peers}\n\
# HELP challenger_relay_proofs_total Total Merkle proofs served to clients.\n\
# TYPE challenger_relay_proofs_total counter\n\
challenger_relay_proofs_total {proofs_total}\n\
# HELP challenger_relay_submits_total Total signed transactions broadcast to XRPL peers.\n\
# TYPE challenger_relay_submits_total counter\n\
challenger_relay_submits_total {submits_total}\n\
# HELP challenger_relay_lagged_drops_total Total broadcast frames dropped due to slow WebSocket clients.\n\
# TYPE challenger_relay_lagged_drops_total counter\n\
challenger_relay_lagged_drops_total {lagged_drops_total}\n\
# HELP challenger_relay_latest_ledger_seq Latest quorum-validated XRPL ledger sequence observed.\n\
# TYPE challenger_relay_latest_ledger_seq gauge\n\
challenger_relay_latest_ledger_seq {latest_ledger_seq}\n"
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    (StatusCode::OK, headers, body).into_response()
}

async fn unl_handler(State(state): State<Arc<AppState>>) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );

    if let Some(body) = state.cached_unl.read().await.clone() {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=60, s-maxage=120"),
        );
        return (StatusCode::OK, headers, body).into_response();
    }
    headers.insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (
        StatusCode::SERVICE_UNAVAILABLE,
        headers,
        serde_json::json!({ "error": "UNL not cached yet; retry shortly" }).to_string(),
    )
        .into_response()
}

enum SlotError {
    GlobalCap,
    PerIpCap,
}

struct ClientSlotGuard {
    state: Arc<AppState>,
    ip: IpAddr,
    active: usize,
    compact: bool,
}

impl ClientSlotGuard {
    fn try_acquire(state: Arc<AppState>, raw_ip: IpAddr) -> Result<Self, SlotError> {
        let ip = normalize_client_ip(raw_ip);
        {
            let mut per_ip = state
                .active_per_ip
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let entry = per_ip.entry(ip).or_insert(0);
            if *entry >= state.config.max_clients_per_ip {
                return Err(SlotError::PerIpCap);
            }
            *entry += 1;
        }

        let max = state.config.max_clients;
        let prev = {
            let mut cur = state.active_clients.load(Ordering::Acquire);
            loop {
                if cur >= max {
                    let mut per_ip = state
                        .active_per_ip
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
                match state.active_clients.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(p) => break p,
                    Err(actual) => cur = actual,
                }
            }
        };

        Ok(Self {
            state,
            ip,
            active: prev + 1,
            compact: false,
        })
    }

    fn set_compact(&mut self, compact: bool) {
        if compact != self.compact {
            self.compact = compact;
            if compact {
                self.state.compact_clients.fetch_add(1, Ordering::Relaxed);
            } else {
                self.state.compact_clients.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

impl Drop for ClientSlotGuard {
    fn drop(&mut self) {
        if self.compact {
            self.state.compact_clients.fetch_sub(1, Ordering::Relaxed);
        }
        self.state.active_clients.fetch_sub(1, Ordering::AcqRel);
        let mut per_ip = self
            .state
            .active_per_ip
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
    let client_ip = extract_client_ip(
        &headers,
        addr.ip(),
        state.config.trust_cf_headers,
        state.config.trust_forwarded_for,
    );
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
    ws.write_buffer_size(WS_WRITE_BUFFER_BYTES)
        .max_write_buffer_size(WS_MAX_WRITE_BUFFER_BYTES)
        .max_message_size(WS_MAX_MESSAGE_BYTES)
        .max_frame_size(WS_MAX_FRAME_BYTES)
        .on_upgrade(move |socket| handle_ws_client(socket, client_ip, state, slot))
}

/// Normalizes IPv6 client addresses to their `/48` network prefix (unwrapping IPv4-mapped first).
fn normalize_client_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0))
            }
        }
    }
}

fn is_trusted_proxy_v4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
    v4.is_loopback() || v4.is_private() || is_cgnat
}

fn is_trusted_proxy_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_trusted_proxy_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                is_trusted_proxy_v4(v4)
            } else {
                v6.is_loopback() || v6.is_unique_local()
            }
        }
    }
}

/// Extracts the normalized client IP, reading `CF-Connecting-IP` when `--trust-cf-headers`
/// is enabled and/or the rightmost untrusted `X-Forwarded-For` IP when `--trust-forwarded-for`
/// is enabled, ONLY when the peer socket is loopback, RFC1918/Docker bridge, or Tailscale CGNAT/ULA.
fn extract_client_ip(
    headers: &HeaderMap,
    peer_ip: IpAddr,
    trust_cf_headers: bool,
    trust_forwarded_for: bool,
) -> IpAddr {
    if is_trusted_proxy_ip(peer_ip) {
        if trust_cf_headers {
            if let Some(ip) = headers
                .get("cf-connecting-ip")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
            {
                return normalize_client_ip(ip);
            }
        }
        if trust_forwarded_for {
            let mut rightmost_valid: Option<IpAddr> = None;
            for val in headers.get_all("x-forwarded-for").iter().rev() {
                if let Ok(s) = val.to_str() {
                    for part in s.rsplit(',') {
                        if let Ok(ip) = part.trim().parse::<IpAddr>() {
                            if rightmost_valid.is_none() {
                                rightmost_valid = Some(ip);
                            }
                            if !is_trusted_proxy_ip(ip) {
                                return normalize_client_ip(ip);
                            }
                        }
                    }
                }
            }
            if let Some(ip) = rightmost_valid {
                return normalize_client_ip(ip);
            }
        }
    }
    normalize_client_ip(peer_ip)
}

fn broadcast_item_to_ws_message(item: BroadcastItem, compact_mode: bool) -> Option<Message> {
    match item {
        BroadcastItem::Text {
            text,
            skip_in_compact,
        } => {
            if compact_mode && skip_in_compact {
                None
            } else {
                Some(Message::Text(text.as_ref().clone()))
            }
        }
        BroadcastItem::HeaderOrManifest(bytes) => Some(Message::Binary(bytes.as_ref().clone())),
        BroadcastItem::Validation { bytes, surplus } => {
            if compact_mode && surplus {
                None
            } else {
                Some(Message::Binary(bytes.as_ref().clone()))
            }
        }
        BroadcastItem::Proposal(bytes) => {
            if compact_mode {
                None
            } else {
                Some(Message::Binary(bytes.as_ref().clone()))
            }
        }
    }
}

async fn ws_send_timeout(
    ws_tx: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    msg: Message,
) -> bool {
    matches!(
        tokio::time::timeout(WS_WRITE_TIMEOUT, ws_tx.send(msg)).await,
        Ok(Ok(()))
    )
}

async fn ws_feed_timeout(
    ws_tx: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    msg: Message,
) -> bool {
    matches!(
        tokio::time::timeout(WS_WRITE_TIMEOUT, ws_tx.feed(msg)).await,
        Ok(Ok(()))
    )
}

async fn ws_flush_timeout(
    ws_tx: &mut futures_util::stream::SplitSink<WebSocket, Message>,
) -> bool {
    matches!(
        tokio::time::timeout(WS_WRITE_TIMEOUT, ws_tx.flush()).await,
        Ok(Ok(()))
    )
}

async fn handle_ws_client(
    socket: WebSocket,
    ip: IpAddr,
    state: Arc<AppState>,
    mut slot: ClientSlotGuard,
) {
    let active = slot.active;
    let (mut ws_tx, mut ws_rx) = socket.split();
    let mut rx = state.broadcast_tx.subscribe();

    // Send hello + recent quorum-validated headers + deduplicated validations with 5s write timeout.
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
        if !ws_feed_timeout(&mut ws_tx, Message::Text(json)).await {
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
        if !ws_feed_timeout(&mut ws_tx, Message::Binary(frame.as_ref().clone())).await {
            return;
        }
    }

    let recent_vals: Vec<Arc<Vec<u8>>> = state
        .recent_validations
        .read()
        .await
        .iter()
        .map(|(_, frame)| Arc::clone(frame))
        .collect();
    for frame in recent_vals {
        if !ws_feed_timeout(&mut ws_tx, Message::Binary(frame.as_ref().clone())).await {
            return;
        }
    }
    if !ws_flush_timeout(&mut ws_tx).await {
        return;
    }

    let (direct_tx, mut direct_rx) = tokio::sync::mpsc::channel::<String>(32);
    let conn_inflight = Arc::new(Semaphore::new(4));
    let mut frame_window: VecDeque<Instant> = VecDeque::with_capacity(64);
    let mut bad_frames: u32 = 0;
    let mut compact_mode = true;
    slot.set_compact(true);
    let mut last_client_activity = Instant::now();
    let idle_sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(
        last_client_activity + WS_CLIENT_IDLE_TIMEOUT,
    ));
    tokio::pin!(idle_sleep);
    let mut ping_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + WS_PING_INTERVAL,
        WS_PING_INTERVAL,
    );
    ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    const MAX_FRAMES_PER_10S: usize = 60;
    const MAX_BAD_FRAMES: u32 = 10;

    loop {
        tokio::select! {
            _ = &mut idle_sleep => {
                debug!(%ip, "closing stalled half-open WebSocket after 45s inactivity");
                break;
            }
            _ = ping_tick.tick() => {
                if last_client_activity.elapsed() >= WS_CLIENT_IDLE_TIMEOUT {
                    break;
                }
                if !ws_send_timeout(&mut ws_tx, Message::Ping(Vec::new())).await {
                    break;
                }
            }
            bcast = rx.recv() => {
                let first_msg = match bcast {
                    Ok(item) => broadcast_item_to_ws_message(item, compact_mode),
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        state.lagged_drops.fetch_add(n, Ordering::Relaxed);
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                let Some(msg) = first_msg else {
                    continue;
                };
                if !ws_feed_timeout(&mut ws_tx, msg).await {
                    break;
                }
                let mut closed = false;
                let mut send_failed = false;
                let mut extra_fed = 0usize;
                let mut drained = 0usize;
                while extra_fed < 15 && drained < 64 {
                    match rx.try_recv() {
                        Ok(item) => {
                            drained += 1;
                            if let Some(next_msg) = broadcast_item_to_ws_message(item, compact_mode) {
                                if !ws_feed_timeout(&mut ws_tx, next_msg).await {
                                    send_failed = true;
                                    break;
                                }
                                extra_fed += 1;
                            }
                        }
                        Err(broadcast::error::TryRecvError::Lagged(n)) => {
                            state.lagged_drops.fetch_add(n, Ordering::Relaxed);
                        }
                        Err(broadcast::error::TryRecvError::Empty) => break,
                        Err(broadcast::error::TryRecvError::Closed) => {
                            closed = true;
                            break;
                        }
                    }
                }
                if send_failed || !ws_flush_timeout(&mut ws_tx).await || closed {
                    break;
                }
            }
            Some(text) = direct_rx.recv() => {
                if !ws_send_timeout(&mut ws_tx, Message::Text(text)).await {
                    break;
                }
            }
            incoming = ws_rx.next() => {
                if incoming.as_ref().is_some_and(Result::is_ok) {
                    last_client_activity = Instant::now();
                    idle_sleep.as_mut().reset(tokio::time::Instant::from_std(
                        last_client_activity + WS_CLIENT_IDLE_TIMEOUT,
                    ));
                }
                if matches!(
                    incoming,
                    Some(Ok(
                        Message::Text(_)
                            | Message::Binary(_)
                            | Message::Ping(_)
                            | Message::Pong(_)
                            | Message::Close(_)
                    ))
                ) {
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
                                if !ws_send_timeout(&mut ws_tx, Message::Pong(Vec::new())).await {
                                    break;
                                }
                            }
                            Ok(ClientMsg::SetMode { compact }) => {
                                compact_mode = compact;
                                slot.set_compact(compact);
                            }
                            Ok(ClientMsg::ProofReq { id, ledger_hash, key, map_type }) => {
                                if !state.check_per_ip_proof_rate_limit(ip).await {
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
                                        if !ws_send_timeout(&mut ws_tx, Message::Text(j)).await {
                                            break;
                                        }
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
                                        if !ws_send_timeout(&mut ws_tx, Message::Text(j)).await {
                                            break;
                                        }
                                    }
                                    continue;
                                };
                                let st = Arc::clone(&state);
                                let reply_tx = direct_tx.clone();
                                tokio::spawn(async move {
                                    let _conn_permit = conn_permit;
                                    let res = handle_proof_request(&st, ip, id, ledger_hash, key, map_type).await;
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
                                        if !ws_send_timeout(&mut ws_tx, Message::Text(j)).await {
                                            break;
                                        }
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
                                        if !ws_send_timeout(&mut ws_tx, Message::Text(j)).await {
                                            break;
                                        }
                                    }
                                    continue;
                                };
                                let Ok(submit_permit) = Arc::clone(&state.inflight_submit).try_acquire_owned() else {
                                    state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                                    let err = ServerMsg::SubmitRes {
                                        id,
                                        tx_hash: None,
                                        peers_sent: 0,
                                        error: Some("relay busy; try again shortly".to_owned()),
                                    };
                                    if let Ok(j) = serde_json::to_string(&err) {
                                        if !ws_send_timeout(&mut ws_tx, Message::Text(j)).await {
                                            break;
                                        }
                                    }
                                    continue;
                                };
                                let st = Arc::clone(&state);
                                let reply_tx = direct_tx.clone();
                                tokio::spawn(async move {
                                    let _permits = (conn_permit, submit_permit);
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
                                    if !ws_send_timeout(&mut ws_tx, Message::Text(j)).await {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if !ws_send_timeout(&mut ws_tx, Message::Pong(p)).await {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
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
    const MAX_TX_BLOB_BYTES: usize = 7 * 1024;
    let make_err = |msg: String| ServerMsg::SubmitRes {
        id: id.clone(),
        tx_hash: None,
        peers_sent: 0,
        error: Some(msg),
    };
    let trimmed = tx_blob_hex.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TX_BLOB_BYTES * 2 {
        return make_err("tx_blob is empty or exceeds size limit".to_owned());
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
    state.submits_relayed.fetch_add(1, Ordering::Relaxed);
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
    client_ip: IpAddr,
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

    // Reject ledger hashes the relay has not seen quorum-validated (prevents upstream DoS
    // with random/unvalidated ledger hashes) without contending on edge_verifier's write lock.
    if !state.is_quorum_hash(&lh_arr).await {
        return make_err("ledger_hash has not been quorum-validated by this relay".to_owned());
    }

    let ledger_hash = Hash256(lh_arr);
    let key = Hash256(key_arr);
    let proof_key = (ledger_hash, key, map_type);

    // 1. Fast path: serve from verified 25s positive cache or 20s negative cache BEFORE taking
    //    any per-IP/global inflight slot or charging the global upstream proof budget.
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

    // 2. Fast coalesce: if an identical proof request is already in flight, join it without
    //    consuming per-IP/global inflight permits or charging the global proof budget.
    let (tx, mut rx) = oneshot::channel();
    let mut tx_opt = Some(tx);
    let already_pending = {
        let mut pending = state.pending_proofs.lock().await;
        if let Some(waiters) = pending.get_mut(&proof_key) {
            if !waiters.is_empty() {
                if let Some(t) = tx_opt.take() {
                    waiters.push(t);
                }
                true
            } else {
                false
            }
        } else {
            false
        }
    };

    if already_pending {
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

    // 3. Acquire per-IP inflight, global inflight, and global proof budget BEFORE inserting
    //    into `pending_proofs` so a limit rejection can never cancel coalesced waiters.
    let Some(_per_ip_permit) = state.try_acquire_per_ip_inflight(client_ip) else {
        state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
        return make_err("too many concurrent upstream proof requests from this IP".to_owned());
    };
    let Ok(_global_permit) = Arc::clone(&state.inflight_upstream).try_acquire_owned() else {
        state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
        return make_err("relay busy; try again shortly".to_owned());
    };
    if !state.try_charge_global_proof_budget().await {
        return make_err("rate limit exceeded".to_owned());
    }

    let is_first = {
        let mut pending = state.pending_proofs.lock().await;
        let entry = pending.entry(proof_key).or_default();
        let first = entry.is_empty();
        if let Some(t) = tx_opt.take() {
            entry.push(t);
        }
        first
    };

    if !is_first {
        drop(_global_permit);
        drop(_per_ip_permit);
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

    // 3. Request depths 0..=63 along `key` in a single 1-RTT packet with unpredictable cookie.
    let itype = match map_type {
        TMLedgerMapType::LmAccountState => TMLedgerInfoType::LiAsNode,
        TMLedgerMapType::LmTransaction => TMLedgerInfoType::LiTxNode,
    };
    let mut node_ids = Vec::with_capacity(64);
    for depth in 0u8..=63 {
        if let Ok(nid) = SHAMapNodeID::new(depth, *key.as_bytes()) {
            node_ids.push(nid.to_bytes());
        }
    }
    let cookie = {
        let mut guard = state.cookie_to_proof.lock().await;
        let mut c = state.next_unpredictable_cookie();
        while guard.contains_key(&c) {
            c = state.next_unpredictable_cookie();
        }
        guard.insert(c, (proof_key, peers.len() > 1));
        c
    };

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
                if let Some(entry) = state.cookie_to_proof.lock().await.get_mut(&cookie) {
                    entry.1 = false;
                }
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
            if !is_transient_proof_error(&err) {
                state.put_neg_cached_proof(proof_key, err.clone()).await;
            }
            make_err(err)
        }
    }
}

fn is_transient_proof_error(err: &str) -> bool {
    err.contains("timed out")
        || err.contains("failed to send")
        || err.contains("cancelled")
        || err.contains("no connected XRPL peers")
        || err.contains("relay busy")
        || err.contains("rate limit")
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
            let Ok(nid) = SHAMapNodeID::new(d.min(255) as u8, *leaf_key) else {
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

fn has_unsafe_path_component(rel: &Path) -> bool {
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                if seg.to_string_lossy().starts_with('.') {
                    return true;
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return true;
            }
        }
    }
    false
}

fn if_none_match_matches(req_headers: &HeaderMap, etag: &str) -> bool {
    for val in req_headers.get_all(header::IF_NONE_MATCH) {
        if let Ok(s) = val.to_str() {
            for tag in s.split(',') {
                let candidate = tag.trim();
                if candidate == "*" {
                    return true;
                }
                let stripped = candidate.strip_prefix("W/").unwrap_or(candidate);
                if stripped == etag {
                    return true;
                }
            }
        }
    }
    false
}

async fn static_handler(
    uri: Uri,
    req_headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Response {
    let Some(canonical_dir) = &state.canonical_static_dir else {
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

    if has_unsafe_path_component(&rel) {
        return StatusCode::FORBIDDEN.into_response();
    }

    let full = canonical_dir.join(&rel);
    let cached = state.static_cache.read().await.get(&full).cloned();
    let entry = if let Some(hit) = cached {
        match tokio::fs::metadata(&full).await {
            Ok(meta)
                if meta.is_file()
                    && meta.len() == hit.len
                    && meta.modified().ok() == hit.mtime =>
            {
                hit
            }
            Ok(meta) if meta.is_file() => {
                if meta.len() > MAX_STATIC_FILE_BYTES {
                    return StatusCode::PAYLOAD_TOO_LARGE.into_response();
                }
                let Ok(canonical_file) = tokio::fs::canonicalize(&full).await else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                if !canonical_file.starts_with(canonical_dir) {
                    return StatusCode::FORBIDDEN.into_response();
                }
                let Ok(bytes) = tokio::fs::read(&canonical_file).await else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                let etag = format!(
                    "\"{}\"",
                    hex::encode(&xrpl_crypto::sha512_half(&bytes)[..16])
                );
                let fresh = CachedStaticFile {
                    bytes: Arc::from(bytes),
                    mtime: meta.modified().ok(),
                    len: meta.len(),
                    etag,
                    mime: mime_for_path(&canonical_file),
                };
                insert_static_cache(&state.static_cache, full, fresh.clone()).await;
                fresh
            }
            _ => {
                state.static_cache.write().await.remove(&full);
                return StatusCode::NOT_FOUND.into_response();
            }
        }
    } else {
        let Ok(canonical_file) = tokio::fs::canonicalize(&full).await else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if !canonical_file.starts_with(canonical_dir) {
            return StatusCode::FORBIDDEN.into_response();
        }
        let Ok(meta) = tokio::fs::metadata(&canonical_file).await else {
            return StatusCode::NOT_FOUND.into_response();
        };
        if !meta.is_file() {
            return StatusCode::NOT_FOUND.into_response();
        }
        if meta.len() > MAX_STATIC_FILE_BYTES {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        }
        let Ok(bytes) = tokio::fs::read(&canonical_file).await else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let etag = format!(
            "\"{}\"",
            hex::encode(&xrpl_crypto::sha512_half(&bytes)[..16])
        );
        let fresh = CachedStaticFile {
            bytes: Arc::from(bytes),
            mtime: meta.modified().ok(),
            len: meta.len(),
            etag,
            mime: mime_for_path(&canonical_file),
        };
        insert_static_cache(&state.static_cache, full, fresh.clone()).await;
        fresh
    };

    let cache_ctl = match rel.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "wasm" | "png" | "jpg" | "jpeg" | "webp" | "svg" => {
            "public, max-age=3600, s-maxage=3600"
        }
        _ => "no-cache, must-revalidate",
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(entry.mime));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache_ctl));
    if let Ok(etag_val) = HeaderValue::from_str(&entry.etag) {
        headers.insert(header::ETAG, etag_val);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(STATIC_CSP),
    );
    if is_cross_origin_static_asset(req_path) {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
        headers.insert(
            HeaderName::from_static("cross-origin-resource-policy"),
            HeaderValue::from_static("cross-origin"),
        );
    }

    if if_none_match_matches(&req_headers, &entry.etag) {
        return (StatusCode::NOT_MODIFIED, headers).into_response();
    }
    (StatusCode::OK, headers, entry.bytes.to_vec()).into_response()
}

async fn insert_static_cache(
    cache_lock: &RwLock<HashMap<PathBuf, CachedStaticFile>>,
    key: PathBuf,
    entry: CachedStaticFile,
) {
    let entry_len = entry.bytes.len();
    if entry_len > STATIC_CACHE_MAX_BYTES {
        return;
    }
    let mut cache = cache_lock.write().await;
    cache.remove(&key);
    let mut total_bytes: usize = cache.values().map(|v| v.bytes.len()).sum();
    while cache.len() >= STATIC_CACHE_MAX_FILES
        || total_bytes.saturating_add(entry_len) > STATIC_CACHE_MAX_BYTES
    {
        let Some(evict_key) = cache.keys().next().cloned() else {
            break;
        };
        if let Some(removed) = cache.remove(&evict_key) {
            total_bytes = total_bytes.saturating_sub(removed.bytes.len());
        }
    }
    cache.insert(key, entry);
}

fn is_cross_origin_static_asset(req_path: &str) -> bool {
    let lower = req_path.trim_start_matches('/').to_ascii_lowercase();
    lower.starts_with("embed/")
        || lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".wasm")
        || lower.ends_with(".d.ts")
}

fn mime_for_path(path: &Path) -> &'static str {
    if path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".d.ts"))
    {
        return "text/typescript; charset=utf-8";
    }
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
    fn extract_client_ip_requires_trust_cf_headers_flag_and_ignores_xff() {
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", "203.0.113.42".parse().unwrap());
        headers.insert("x-forwarded-for", "198.51.100.99".parse().unwrap());

        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let bridge: IpAddr = "172.18.0.1".parse().unwrap();
        let pub_ip: IpAddr = "198.51.100.7".parse().unwrap();

        // Disabled by default: CF-Connecting-IP and XFF ignored even on loopback!
        assert_eq!(extract_client_ip(&headers, lo, false, false), lo);
        assert_eq!(extract_client_ip(&headers, bridge, false, false), bridge);

        // Enabled: CF-Connecting-IP trusted ONLY on loopback / RFC1918, never on public peer IP!
        assert_eq!(
            extract_client_ip(&headers, lo, true, false),
            "203.0.113.42".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            extract_client_ip(&headers, bridge, true, false),
            "203.0.113.42".parse::<IpAddr>().unwrap()
        );
        assert_eq!(extract_client_ip(&headers, pub_ip, true, false), pub_ip);

        // X-Forwarded-For alone is NEVER trusted when --trust-forwarded-for is false.
        let mut xff_only = HeaderMap::new();
        xff_only.insert("x-forwarded-for", "203.0.113.77, 10.0.0.1".parse().unwrap());
        assert_eq!(extract_client_ip(&xff_only, lo, true, false), lo);

        // When --trust-forwarded-for is true, rightmost untrusted XFF IP is trusted ONLY from proxy IPs.
        assert_eq!(
            extract_client_ip(&xff_only, lo, false, true),
            "203.0.113.77".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            extract_client_ip(&xff_only, bridge, false, true),
            "203.0.113.77".parse::<IpAddr>().unwrap()
        );
        assert_eq!(extract_client_ip(&xff_only, pub_ip, false, true), pub_ip);

        // Spoofed leftmost XFF IPs are ignored: rightmost untrusted IP wins.
        let mut spoofed_xff = HeaderMap::new();
        spoofed_xff.insert("x-forwarded-for", "1.2.3.4, 5.6.7.8".parse().unwrap());
        assert_eq!(
            extract_client_ip(&spoofed_xff, lo, false, true),
            "5.6.7.8".parse::<IpAddr>().unwrap()
        );

        // Multiple XFF headers + trailing private hop: rightmost untrusted IP across all headers wins.
        let mut multi_xff = HeaderMap::new();
        multi_xff.append("x-forwarded-for", "1.2.3.4".parse().unwrap());
        multi_xff.append("x-forwarded-for", "5.6.7.8, 10.0.0.1".parse().unwrap());
        assert_eq!(
            extract_client_ip(&multi_xff, lo, false, true),
            "5.6.7.8".parse::<IpAddr>().unwrap()
        );

        // If all XFF IPs are private/trusted, fall back to the rightmost valid IP.
        let mut all_private_xff = HeaderMap::new();
        all_private_xff.insert("x-forwarded-for", "10.0.0.2, 10.0.0.1".parse().unwrap());
        assert_eq!(
            extract_client_ip(&all_private_xff, lo, false, true),
            "10.0.0.1".parse::<IpAddr>().unwrap()
        );

        // When both flags are set, CF-Connecting-IP takes precedence over X-Forwarded-For.
        assert_eq!(
            extract_client_ip(&headers, lo, true, true),
            "203.0.113.42".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn extract_client_ip_trusts_tailscale_cgnat_and_ula_only_when_enabled() {
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", "203.0.113.42".parse().unwrap());

        let tailscale_v4: IpAddr = "100.114.22.105".parse().unwrap();
        let tailscale_ula: IpAddr = "fd7a:115c:a1e0::1".parse().unwrap();
        let non_cgnat_100: IpAddr = "100.128.0.1".parse().unwrap();
        let pub_ip: IpAddr = "198.51.100.7".parse().unwrap();
        let cf_client: IpAddr = "203.0.113.42".parse().unwrap();

        // When trust_cf_headers == false, Tailscale peer IP is NOT trusted for CF-Connecting-IP.
        assert_eq!(
            extract_client_ip(&headers, tailscale_v4, false, false),
            tailscale_v4
        );
        assert_eq!(
            extract_client_ip(&headers, tailscale_ula, false, false),
            normalize_client_ip(tailscale_ula)
        );

        // When trust_cf_headers == true, Tailscale CGNAT (100.64.0.0/10) and ULA ARE trusted.
        assert_eq!(
            extract_client_ip(&headers, tailscale_v4, true, false),
            cf_client
        );
        assert_eq!(
            extract_client_ip(&headers, tailscale_ula, true, false),
            cf_client
        );

        // Public IPs (including 100.128.0.1 outside 100.64.0.0/10 and 198.51.100.7) are NEVER trusted.
        assert_eq!(
            extract_client_ip(&headers, non_cgnat_100, true, false),
            non_cgnat_100
        );
        assert_eq!(extract_client_ip(&headers, pub_ip, true, false), pub_ip);
    }

    #[test]
    fn normalize_client_ip_masks_ipv6_to_slash_48_and_preserves_v4_mapped() {
        let a: IpAddr = "2001:db8:abcd:0012:1111:2222:3333:4444".parse().unwrap();
        let b: IpAddr = "2001:db8:abcd:9999:ffff:eeee:dddd:cccc".parse().unwrap();
        let expected: IpAddr = "2001:db8:abcd::".parse().unwrap();
        assert_eq!(normalize_client_ip(a), expected);
        assert_eq!(normalize_client_ip(b), expected);

        let v4_mapped: IpAddr = "::ffff:203.0.113.5".parse().unwrap();
        assert_eq!(
            normalize_client_ip(v4_mapped),
            "203.0.113.5".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn rate_limit_reclaims_expired_and_evicts_lru_at_cap() {
        let mut rl = RateLimitMap::new();
        let start = Instant::now();
        let window = Duration::from_secs(60);

        for i in 0..MAX_RATE_LIMIT_IPS as u32 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            assert!(rl.check_at(ip, 5, window, start));
        }
        assert_eq!(rl.len(), MAX_RATE_LIMIT_IPS);

        // New legitimate IP succeeds by evicting the LRU entry instead of being refused.
        let overflow_ip: IpAddr = "203.0.113.99".parse().unwrap();
        assert!(rl.check_at(overflow_ip, 5, window, start));
        assert_eq!(rl.len(), MAX_RATE_LIMIT_IPS);
        let oldest_ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000));
        assert!(!rl.buckets.contains_key(&oldest_ip));

        // Different /64 subnets in the same /48 share the same IPv6 bucket.
        let mut rl6 = RateLimitMap::new();
        let v6_a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:1:9999::9999".parse().unwrap();
        assert!(rl6.check_at(v6_a, 2, window, start));
        assert!(rl6.check_at(v6_b, 2, window, start));
        assert!(!rl6.check_at(v6_b, 2, window, start));

        // Past window: oldest entries reclaimed cleanly.
        let later = start + Duration::from_secs(61);
        assert!(rl.check_at(overflow_ip, 5, window, later));
        assert!(rl.len() <= MAX_RATE_LIMIT_IPS);
    }

    #[test]
    fn proof_response_bounds_reject_oversized_or_deep_payloads() {
        let ok_resp = TMProofPathResponse {
            key: Hash256([0u8; 32]),
            ledger_hash: Hash256([0u8; 32]),
            map_type: TMLedgerMapType::LmAccountState,
            ledger_header: Some(vec![0u8; 118]),
            path: vec![vec![0u8; 513]; 10],
            error: None,
        };
        assert!(check_proof_response_bounds(&ok_resp));

        let too_many_nodes = TMProofPathResponse {
            path: vec![vec![0u8; 16]; 65],
            ..ok_resp.clone()
        };
        assert!(!check_proof_response_bounds(&too_many_nodes));

        let too_many_bytes = TMProofPathResponse {
            path: vec![vec![0u8; 4096]; 33],
            ..ok_resp
        };
        assert!(!check_proof_response_bounds(&too_many_bytes));
    }

    #[test]
    fn dotfile_and_traversal_paths_rejected() {
        assert!(has_unsafe_path_component(Path::new(".env")));
        assert!(has_unsafe_path_component(Path::new("sub/.git/config")));
        assert!(has_unsafe_path_component(Path::new("../etc/passwd")));
        assert!(!has_unsafe_path_component(Path::new("index.html")));
        assert!(!has_unsafe_path_component(Path::new("pkg/xrpl_light_wasm_bg.wasm")));
    }

    #[test]
    fn cli_trust_cf_headers_and_per_ip_flags_parse() {
        let default_cfg = parse_args_from(std::iter::empty::<&str>()).unwrap();
        assert!(!default_cfg.trust_cf_headers);
        assert!(!default_cfg.trust_forwarded_for);
        assert_eq!(default_cfg.max_clients_per_ip, 16);
        assert_eq!(default_cfg.max_global_proofs_per_min, 12_000);

        let prod_cfg = parse_args_from([
            "--trust-cf-headers",
            "--trust-forwarded-for",
            "--max-clients-per-ip",
            "24",
            "--max-global-proofs-per-min",
            "24000",
        ])
        .unwrap();
        assert!(prod_cfg.trust_cf_headers);
        assert!(prod_cfg.trust_forwarded_for);
        assert_eq!(prod_cfg.max_clients_per_ip, 24);
        assert_eq!(prod_cfg.max_global_proofs_per_min, 24_000);
    }

    #[test]
    fn cross_origin_static_assets_match_embed_and_module_extensions() {
        assert!(is_cross_origin_static_asset("embed/challenger-xrpl.js"));
        assert!(is_cross_origin_static_asset("/embed/anything.json"));
        assert!(is_cross_origin_static_asset("pkg/xrpl_light_wasm.js"));
        assert!(is_cross_origin_static_asset("pkg/xrpl_light_wasm_bg.wasm"));
        assert!(is_cross_origin_static_asset("pkg/xrpl_light_wasm.d.ts"));
        assert!(!is_cross_origin_static_asset("index.html"));
        assert!(!is_cross_origin_static_asset("style.css"));
    }

    #[test]
    fn transient_proof_errors_are_never_negatively_cached() {
        assert!(is_transient_proof_error("timed out waiting for peer proof response"));
        assert!(is_transient_proof_error("failed to send proof request to peers"));
        assert!(is_transient_proof_error("failed to send proof request to peer"));
        assert!(is_transient_proof_error("proof request cancelled"));
        assert!(!is_transient_proof_error("NoLedger"));
        assert!(!is_transient_proof_error("NoNode"));
    }

    #[test]
    fn client_msg_set_mode_deserializes_cleanly() {
        let msg: ClientMsg =
            serde_json::from_str(r#"{"type":"set_mode","compact":true}"#).unwrap();
        assert!(matches!(msg, ClientMsg::SetMode { compact: true }));

        let msg_off: ClientMsg =
            serde_json::from_str(r#"{"type":"set_mode","compact":false}"#).unwrap();
        assert!(matches!(msg_off, ClientMsg::SetMode { compact: false }));
    }

    #[tokio::test]
    async fn proof_request_hardening_quorum_cache_per_ip_and_budget() {
        let cfg = parse_args_from(std::iter::empty::<&str>()).unwrap();
        let node_sk = NodePrivateKey::from_secret_key(SecretKey::random());
        let node_pk = node_sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let overlay_cfg = OverlayConfig::new(node_pk, node_sk, "127.0.0.1:0".parse().unwrap());
        let (overlay, _rx) = OverlayManager::start(overlay_cfg).await.unwrap();
        let (broadcast_tx, _) = broadcast::channel::<BroadcastItem>(16);
        let edge_verifier = LightVerifier::new(&cfg.publisher_key).unwrap();

        let state = Arc::new(AppState {
            config: cfg.clone(),
            canonical_static_dir: None,
            static_cache: RwLock::new(HashMap::new()),
            overlay,
            broadcast_tx,
            pending_proofs: Mutex::new(HashMap::new()),
            cookie_to_proof: Mutex::new(HashMap::new()),
            next_cookie: AtomicU64::new(1),
            cookie_secret: 0x1234_5678,
            proof_cache: RwLock::new(BoundedTtlMap::new(PROOF_CACHE_CAPACITY)),
            proof_neg_cache: RwLock::new(BoundedTtlMap::new(PROOF_CACHE_CAPACITY)),
            recent_tx_hashes: Mutex::new(BoundedTtlMap::new(PROOF_CACHE_CAPACITY)),
            banned_ips: Mutex::new(HashMap::new()),
            proof_rr: AtomicUsize::new(0),
            discovered_peers: Mutex::new(VecDeque::new()),
            cached_unl: RwLock::new(None),
            edge_verifier: RwLock::new(edge_verifier),
            quorum_hashes: RwLock::new(HashSet::new()),
            quorum_hash_order: Mutex::new(VecDeque::new()),
            recent_headers: RwLock::new(VecDeque::new()),
            recent_validations: RwLock::new(VecDeque::new()),
            latest_ledger_seq: AtomicU64::new(0),
            active_clients: AtomicUsize::new(0),
            compact_clients: AtomicUsize::new(0),
            active_per_ip: std::sync::Mutex::new(HashMap::new()),
            validations_relayed: AtomicU64::new(0),
            proposals_relayed: AtomicU64::new(0),
            non_unl_filtered: AtomicU64::new(0),
            proofs_served: AtomicU64::new(0),
            submits_relayed: AtomicU64::new(0),
            lagged_drops: AtomicU64::new(0),
            proof_cache_hits: AtomicU64::new(0),
            proof_coalesced: AtomicU64::new(0),
            rejected_connections: AtomicU64::new(0),
            rate_limited_requests: AtomicU64::new(0),
            rate_limits: Mutex::new(RateLimitMap::new()),
            submit_rate_limits: Mutex::new(RateLimitMap::new()),
            connect_rate_limits: Mutex::new(RateLimitMap::new()),
            global_proof_window: Mutex::new(VecDeque::new()),
            inflight_upstream: Arc::new(Semaphore::new(cfg.max_inflight_proofs.max(1))),
            inflight_submit: Arc::new(Semaphore::new(MAX_INFLIGHT_SUBMITS)),
            inflight_per_ip: std::sync::Mutex::new(HashMap::new()),
            started_at: Instant::now(),
        });

        let ip1: IpAddr = "203.0.113.10".parse().unwrap();
        let ip2: IpAddr = "203.0.113.11".parse().unwrap();

        // 1. Unvalidated ledger_hash rejected without charging global_proof_window.
        let res = handle_proof_request(
            &state,
            ip1,
            "1".to_owned(),
            "aa".repeat(32),
            "bb".repeat(32),
            "state".to_owned(),
        )
        .await;
        match res {
            ServerMsg::ProofRes { error: Some(e), .. } => {
                assert!(e.contains("quorum-validated"), "unexpected err: {e}");
            }
            other => panic!("expected ProofRes error, got {other:?}"),
        }
        assert_eq!(state.global_proof_window.lock().await.len(), 0);

        // 2. Per-IP inflight cap (8) is well below global cap (64) and isolates IPs.
        assert!(MAX_PER_IP_INFLIGHT_PROOFS < cfg.max_inflight_proofs);
        let mut guards = Vec::new();
        for _ in 0..MAX_PER_IP_INFLIGHT_PROOFS {
            guards.push(state.try_acquire_per_ip_inflight(ip1).unwrap());
        }
        assert!(state.try_acquire_per_ip_inflight(ip1).is_none());
        assert!(state.try_acquire_per_ip_inflight(ip2).is_some());
        drop(guards);
        assert!(state.try_acquire_per_ip_inflight(ip1).is_some());

        // 3. Dedicated submit semaphore is isolated from proof inflight semaphore.
        assert_eq!(state.inflight_submit.available_permits(), MAX_INFLIGHT_SUBMITS);

        // 4. /ready returns 503 when peers == 0 or unl_cached == false.
        let ready_resp = ready_handler(State(Arc::clone(&state))).await;
        assert_eq!(ready_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        // 5. /metrics returns 403 for public IPs and Prometheus text for loopback/private IPs.
        let lo_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let pub_addr: SocketAddr = "203.0.113.50:12345".parse().unwrap();
        let forbidden_resp = metrics_handler(
            HeaderMap::new(),
            ConnectInfo(pub_addr),
            State(Arc::clone(&state)),
        )
        .await;
        assert_eq!(forbidden_resp.status(), StatusCode::FORBIDDEN);

        let metrics_resp = metrics_handler(
            HeaderMap::new(),
            ConnectInfo(lo_addr),
            State(Arc::clone(&state)),
        )
        .await;
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(metrics_resp.into_body(), 16 * 1024)
            .await
            .unwrap();
        let body_str = std::str::from_utf8(&body_bytes).unwrap();
        for metric in [
            "challenger_relay_clients",
            "challenger_relay_peers",
            "challenger_relay_proofs_total",
            "challenger_relay_submits_total",
            "challenger_relay_lagged_drops_total",
            "challenger_relay_latest_ledger_seq",
        ] {
            assert!(body_str.contains(metric), "missing metric: {metric}");
        }
    }

    #[test]
    fn bounded_ttl_map_evicts_oldest_without_wiping() {
        let mut map = BoundedTtlMap::new(3);
        let now = Instant::now();
        let ttl = Duration::from_secs(60);
        map.insert(1u32, "a", ttl, now);
        map.insert(2u32, "b", ttl, now);
        map.insert(3u32, "c", ttl, now);
        assert_eq!(map.len(), 3);

        // Inserting a 4th key evicts only the oldest (1), keeping 2 and 3.
        map.insert(4u32, "d", ttl, now);
        assert_eq!(map.len(), 3);
        assert_eq!(map.get(&1, ttl), None);
        assert_eq!(map.get(&2, ttl), Some(&"b"));
        assert_eq!(map.get(&3, ttl), Some(&"c"));
        assert_eq!(map.get(&4, ttl), Some(&"d"));
    }

    #[test]
    fn if_none_match_handles_strong_weak_and_wildcard_etags() {
        let etag = "\"abc123\"";
        let mut h = HeaderMap::new();
        h.insert(header::IF_NONE_MATCH, "\"abc123\"".parse().unwrap());
        assert!(if_none_match_matches(&h, etag));

        let mut h_weak = HeaderMap::new();
        h_weak.insert(header::IF_NONE_MATCH, "W/\"abc123\"".parse().unwrap());
        assert!(if_none_match_matches(&h_weak, etag));

        let mut h_list = HeaderMap::new();
        h_list.insert(
            header::IF_NONE_MATCH,
            "\"other\", \"abc123\"".parse().unwrap(),
        );
        assert!(if_none_match_matches(&h_list, etag));

        let mut h_star = HeaderMap::new();
        h_star.insert(header::IF_NONE_MATCH, "*".parse().unwrap());
        assert!(if_none_match_matches(&h_star, etag));

        let mut h_miss = HeaderMap::new();
        h_miss.insert(header::IF_NONE_MATCH, "\"different\"".parse().unwrap());
        assert!(!if_none_match_matches(&h_miss, etag));
    }
}
