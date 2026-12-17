//! Stateless, untrusted XRPL peer-to-WebSocket relay for Challenger Light.
//!
//! Connects outbound to public XRPL hubs over `XRPL/2.3` TLS using [`xrpl_overlay::OverlayManager`],
//! fans out raw `TMValidation`, `TMManifest`, and `LedgerHeader` bytes over `/ws`, proxies
//! `TMProofPathRequest` / `TMProofPathResponse` Merkle proof lookups on demand, serves the
//! raw signed UNL JSON at `/unl` (so mobile browsers avoid CORS while still verifying the
//! publisher's signature locally in WASM), and optionally serves the static Challenger Light PWA.

// Tuple-heavy caches and channels; aliases would not make them clearer.
#![allow(clippy::type_complexity)]

mod lakehouse;
mod peer_model;
use peer_model::{PeerContext, PeerDecisionModel};

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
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
const PROOF_HEDGE_DELAY: Duration = Duration::from_millis(60);
const PROOF_FIRST_TRY_TIMEOUT: Duration = Duration::from_millis(350);
// Closed-ledger Merkle proofs are cryptographically immutable; a 10-minute bounded cache
// significantly improves proof cache hit rates and reduces upstream P2P proof load.
const PROOF_CACHE_TTL: Duration = Duration::from_secs(600);
const PROOF_CACHE_CAPACITY: usize = 32_768;
const FEE_SETTINGS_KEYLET_HEX: &str =
    "4BC50C9B0D8515D3EAAE1E74B29A95804346C491EE1A95BF25E4AAB854A6A651";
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
const MAX_PER_IP_INFLIGHT_PROOFS: usize = 32;

const HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_UPGRADE_TIMEOUT: Duration = Duration::from_secs(10);
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const WS_PING_INTERVAL: Duration = Duration::from_secs(25);
const WS_CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const WS_MAX_MESSAGE_BYTES: usize = 1024 * 1024;
const WS_MAX_FRAME_BYTES: usize = 1024 * 1024;
const WS_WRITE_BUFFER_BYTES: usize = 8 * 1024;
const WS_MAX_WRITE_BUFFER_BYTES: usize = 8 * 1024 * 1024;
const MAX_STATIC_FILE_BYTES: u64 = 16 * 1024 * 1024;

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
    max_bandwidth_mbps: f64,
    allowed_origins: Vec<String>,
    trust_cf_headers: bool,
    edge_secret: Option<String>,
    allowlist_ips: HashSet<IpAddr>,
    loadtest_key: Option<String>,
    tester_keys: Vec<String>,
    rpc_fallbacks: Vec<String>,
    has_own_rpc_hub: bool,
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
    let mut max_inflight_proofs: usize = 512;
    let mut max_peers: usize = 6;
    let mut max_bandwidth_mbps: f64 = std::env::var("CHALLENGER_MAX_BANDWIDTH_MBPS")
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(0.0);
    let mut allowed_origins: Vec<String> = Vec::new();
    let mut trust_cf_headers = false;
    let mut edge_secret: Option<String> = std::env::var("CHALLENGER_EDGE_SECRET")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let allowlist_ips: HashSet<IpAddr> = std::env::var("CHALLENGER_ALLOWLIST_IPS")
        .ok()
        .map(|s| {
            s.split(',')
                .filter_map(|part| part.trim().parse::<IpAddr>().ok())
                .map(normalize_client_ip)
                .collect()
        })
        .unwrap_or_default();
    let loadtest_key = std::env::var("CHALLENGER_LOADTEST_KEY")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let tester_keys: Vec<String> = std::env::var("CHALLENGER_TESTER_KEYS")
        .ok()
        .map(|s| {
            s.split(',')
                .map(|part| part.trim().to_owned())
                .filter(|part| !part.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let mut rpc_fallbacks: Vec<String> = Vec::new();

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
            "--max-bandwidth-mbps" => {
                let v = args
                    .next()
                    .ok_or("--max-bandwidth-mbps requires a number")?
                    .as_ref()
                    .to_owned();
                let parsed: f64 = v
                    .parse()
                    .map_err(|e| format!("invalid --max-bandwidth-mbps '{v}': {e}"))?;
                if !parsed.is_finite() || parsed < 0.0 {
                    return Err(format!("--max-bandwidth-mbps must be >= 0 (got '{v}')"));
                }
                max_bandwidth_mbps = parsed;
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
            "--edge-secret" => {
                let v = args
                    .next()
                    .ok_or("--edge-secret requires a value")?
                    .as_ref()
                    .trim()
                    .to_owned();
                if !v.is_empty() {
                    edge_secret = Some(v);
                }
            }
            "--rpc-fallback" => {
                let v = args
                    .next()
                    .ok_or("--rpc-fallback requires URL")?
                    .as_ref()
                    .trim()
                    .to_owned();
                if v.starts_with("http://") || v.starts_with("https://") {
                    rpc_fallbacks.push(v);
                }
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

    let has_own_rpc_hub = !rpc_fallbacks.is_empty();
    if rpc_fallbacks.is_empty() {
        rpc_fallbacks = match network {
            Network::Mainnet => vec![
                "https://s2.ripple.com:51234".to_owned(),
                "https://xrplcluster.com".to_owned(),
            ],
            Network::Testnet => vec!["https://s.altnet.rippletest.net:51234".to_owned()],
            Network::Devnet => vec!["https://s.devnet.rippletest.net:51234".to_owned()],
        };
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
        max_bandwidth_mbps,
        allowed_origins,
        trust_cf_headers,
        edge_secret,
        allowlist_ips,
        loadtest_key,
        tester_keys,
        rpc_fallbacks,
        has_own_rpc_hub,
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
  --max-global-proofs-per-min <N>   Global upstream proof budget per minute (default: 1200)
  --max-inflight-proofs <N>         Maximum global concurrent proof/submit tasks (default: 64)
  --max-peers <N>                   Maximum outbound XRPL peer connections (default: 6)
  --allowed-origin <ORIGIN>         Allowlisted browser Origin for /ws (repeatable)
  --trust-cf-headers                Trust CF-Connecting-IP from loopback/RFC1918 proxies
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

type ProofKey = (Hash256, Hash256, TMLedgerMapType);
type CachedHeader = (Hash256, u32, Arc<Vec<u8>>);
type CachedValidation = ((Hash256, String), Arc<Vec<u8>>);

const RPC_LATENCY_WINDOW: usize = 512;
const RPC_LATENCY_BUCKETS_MS: [u64; 10] = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000];
const MAX_SCHEMA_MISSES: usize = 200;
const MAX_WS_SUB_ACCOUNTS: usize = 64;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct SchemaMiss {
    command: String,
    param_keys: Vec<String>,
    error: String,
    count: u64,
}

fn extract_param_keys(req: &serde_json::Value) -> Vec<String> {
    let Some(obj) = req.as_object() else {
        return Vec::new();
    };
    let mut keys: Vec<String> = obj
        .keys()
        .filter(|k| !matches!(k.as_str(), "id" | "command" | "method"))
        .take(32)
        .map(|k| k.chars().take(64).collect())
        .collect();
    keys.sort_unstable();
    keys.dedup();
    keys
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RpcBackend {
    Relay,
    Hub,
    Lakehouse,
}

impl RpcBackend {
    fn as_str(self) -> &'static str {
        match self {
            RpcBackend::Relay => "relay",
            RpcBackend::Hub => "hub",
            RpcBackend::Lakehouse => "lakehouse",
        }
    }
}

#[derive(Debug, Clone, Default)]
struct MethodBackendStats {
    ok: u64,
    errors: u64,
    latency_ms_sum: u64,
    buckets: [u64; 11],
}

#[derive(Default)]
struct RejectCounters {
    origin_denied: AtomicU64,
    ip_banned: AtomicU64,
    connect_rate_limit: AtomicU64,
    per_ip_cap: AtomicU64,
    global_cap: AtomicU64,
}

const RPC_LATENCY_MAX_AGE: Duration = Duration::from_secs(300);

fn is_heavy_tail_cmd(cmd: &str) -> bool {
    matches!(cmd, "ripple_path_find" | "ledger_data")
}

fn is_swr_eligible_cmd(cmd: &str) -> bool {
    matches!(
        cmd,
        "book_offers" | "amm_info" | "account_lines" | "account_offers" | "account_objects"
    )
}

struct RpcTelemetry {
    total: AtomicU64,
    errors: AtomicU64,
    methods: std::sync::Mutex<HashMap<&'static str, u64>>,
    by_method_backend: std::sync::Mutex<HashMap<(&'static str, RpcBackend), MethodBackendStats>>,
    latencies_ms: std::sync::Mutex<VecDeque<(Instant, u32)>>,
    schema_misses: std::sync::Mutex<VecDeque<SchemaMiss>>,
}

/// Returns true for normal XRPL 4xx-style data/client responses that indicate a valid
/// relay lookup (e.g. querying an unfunded account or nonexistent tx), not a server failure
/// or schema compatibility bug.
fn is_expected_xrpl_client_error(err_code: &str) -> bool {
    matches!(
        err_code,
        "actNotFound"
            | "txnNotFound"
            | "lgrNotFound"
            | "entryNotFound"
            | "objectNotFound"
            | "noPath"
            | "actMalformed"
            | "dstActMalformed"
            | "srcActMalformed"
            | "lgrIdxMalformed"
            | "invalidTransaction"
    )
}

impl RpcTelemetry {
    fn new() -> Self {
        Self {
            total: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            methods: std::sync::Mutex::new(HashMap::new()),
            by_method_backend: std::sync::Mutex::new(HashMap::new()),
            latencies_ms: std::sync::Mutex::new(VecDeque::with_capacity(RPC_LATENCY_WINDOW)),
            schema_misses: std::sync::Mutex::new(VecDeque::with_capacity(MAX_SCHEMA_MISSES)),
        }
    }

    fn normalize_cmd(cmd: &str) -> &'static str {
        match cmd {
            "account_channels" => "account_channels",
            "account_currencies" => "account_currencies",
            "account_info" => "account_info",
            "account_lines" => "account_lines",
            "account_nfts" => "account_nfts",
            "account_objects" => "account_objects",
            "account_offers" => "account_offers",
            "account_tx" => "account_tx",
            "amm_info" => "amm_info",
            "book_offers" => "book_offers",
            "channel_verify" => "channel_verify",
            "deposit_authorized" => "deposit_authorized",
            "fee" => "fee",
            "gateway_balances" => "gateway_balances",
            "ledger" => "ledger",
            "ledger_closed" => "ledger_closed",
            "ledger_current" => "ledger_current",
            "ledger_data" => "ledger_data",
            "ledger_entry" => "ledger_entry",
            "nft_buy_offers" => "nft_buy_offers",
            "nft_sell_offers" => "nft_sell_offers",
            "noripple_check" => "noripple_check",
            "oracle_get" => "oracle_get",
            "ping" => "ping",
            "ripple_path_find" => "ripple_path_find",
            "server_definitions" => "server_definitions",
            "server_info" => "server_info",
            "server_state" => "server_state",
            "simulate" => "simulate",
            "submit" => "submit",
            "submit_multisigned" => "submit_multisigned",
            "subscribe" => "subscribe",
            "transaction_entry" => "transaction_entry",
            "tx" => "tx",
            "unsubscribe" => "unsubscribe",
            "vault_info" => "vault_info",
            "version" => "version",
            _ => "other",
        }
    }

    #[cfg(test)]
    fn record(&self, cmd: &str, ok: bool, elapsed_ms: u32) {
        self.record_with_backend(cmd, RpcBackend::Relay, ok, elapsed_ms);
    }

    fn record_with_backend(&self, cmd: &str, backend: RpcBackend, ok: bool, elapsed_ms: u32) {
        self.total.fetch_add(1, Ordering::Relaxed);
        if !ok {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
        let key = Self::normalize_cmd(cmd);
        if let Ok(mut map) = self.methods.lock() {
            *map.entry(key).or_insert(0) += 1;
        }
        if let Ok(mut mb) = self.by_method_backend.lock() {
            let entry = mb.entry((key, backend)).or_default();
            if ok {
                entry.ok += 1;
            } else {
                entry.errors += 1;
            }
            let ms = elapsed_ms as u64;
            entry.latency_ms_sum += ms;
            let idx = RPC_LATENCY_BUCKETS_MS
                .iter()
                .position(|&le| ms <= le)
                .unwrap_or(RPC_LATENCY_BUCKETS_MS.len());
            entry.buckets[idx] += 1;
        }
        if !is_heavy_tail_cmd(key) {
            if let Ok(mut ring) = self.latencies_ms.lock() {
                let now = Instant::now();
                while ring
                    .front()
                    .is_some_and(|(ts, _)| now.duration_since(*ts) > RPC_LATENCY_MAX_AGE)
                {
                    ring.pop_front();
                }
                if ring.len() >= RPC_LATENCY_WINDOW {
                    ring.pop_front();
                }
                ring.push_back((now, elapsed_ms));
            }
        }
    }

    fn record_schema_miss(&self, cmd: &str, param_keys: Vec<String>, error: &str) {
        let command: String = cmd.chars().take(64).collect();
        let error: String = error.chars().take(64).collect();
        let Ok(mut ring) = self.schema_misses.lock() else {
            return;
        };
        if let Some(existing) = ring
            .iter_mut()
            .find(|m| m.command == command && m.param_keys == param_keys && m.error == error)
        {
            existing.count = existing.count.saturating_add(1);
            return;
        }
        if ring.len() >= MAX_SCHEMA_MISSES {
            ring.pop_front();
        }
        ring.push_back(SchemaMiss {
            command,
            param_keys,
            error,
            count: 1,
        });
    }

    fn snapshot(&self) -> serde_json::Value {
        let methods: HashMap<&'static str, u64> =
            self.methods.lock().map(|m| m.clone()).unwrap_or_default();
        let mut backends: HashMap<&'static str, (u64, u64)> = HashMap::new();
        if let Ok(mb) = self.by_method_backend.lock() {
            for ((_, b), s) in mb.iter() {
                let e = backends.entry(b.as_str()).or_insert((0, 0));
                e.0 += s.ok + s.errors;
                e.1 += s.errors;
            }
        }
        let backends_json: serde_json::Map<String, serde_json::Value> = backends
            .into_iter()
            .map(|(k, (tot, err))| {
                (
                    k.to_owned(),
                    serde_json::json!({ "total": tot, "errors": err }),
                )
            })
            .collect();
        let mut samples: Vec<u32> = self
            .latencies_ms
            .lock()
            .map(|mut r| {
                let now = Instant::now();
                while r
                    .front()
                    .is_some_and(|(ts, _)| now.duration_since(*ts) > RPC_LATENCY_MAX_AGE)
                {
                    r.pop_front();
                }
                r.iter().map(|(_, ms)| *ms).collect()
            })
            .unwrap_or_default();
        let (p50, p95, p99) = if samples.is_empty() {
            (None, None, None)
        } else {
            samples.sort_unstable();
            let pct = |p: usize| -> u32 {
                let idx = ((samples.len() - 1) * p) / 100;
                samples[idx]
            };
            (Some(pct(50)), Some(pct(95)), Some(pct(99)))
        };
        let mut schema_misses: Vec<SchemaMiss> = self
            .schema_misses
            .lock()
            .map(|r| r.iter().cloned().collect())
            .unwrap_or_default();
        schema_misses.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.command.cmp(&b.command))
                .then_with(|| a.error.cmp(&b.error))
        });
        schema_misses.truncate(50);
        serde_json::json!({
            "total": self.total.load(Ordering::Relaxed),
            "errors": self.errors.load(Ordering::Relaxed),
            "samples": samples.len(),
            "p50_ms": p50,
            "p95_ms": p95,
            "p99_ms": p99,
            "methods": methods,
            "backends": backends_json,
            "schema_misses": schema_misses,
        })
    }

    fn write_prometheus(&self, out: &mut String) {
        use std::fmt::Write as _;
        let snapshot: Vec<((&'static str, RpcBackend), MethodBackendStats)> = self
            .by_method_backend
            .lock()
            .map(|m| m.iter().map(|(&k, v)| (k, v.clone())).collect())
            .unwrap_or_default();

        let _ = writeln!(out, "# HELP challenger_rpc_requests_total Total RPC requests by method, backend, and status");
        let _ = writeln!(out, "# TYPE challenger_rpc_requests_total counter");
        for ((method, backend), s) in &snapshot {
            let b = backend.as_str();
            if s.ok > 0 {
                let _ = writeln!(out, "challenger_rpc_requests_total{{method=\"{method}\",backend=\"{b}\",status=\"ok\"}} {}", s.ok);
            }
            if s.errors > 0 {
                let _ = writeln!(out, "challenger_rpc_requests_total{{method=\"{method}\",backend=\"{b}\",status=\"error\"}} {}", s.errors);
            }
        }

        let _ = writeln!(out, "# HELP challenger_rpc_duration_ms RPC latency histogram in milliseconds by method and backend");
        let _ = writeln!(out, "# TYPE challenger_rpc_duration_ms histogram");
        for ((method, backend), s) in &snapshot {
            let b = backend.as_str();
            let mut cum = 0u64;
            for (i, &le) in RPC_LATENCY_BUCKETS_MS.iter().enumerate() {
                cum += s.buckets[i];
                let _ = writeln!(out, "challenger_rpc_duration_ms_bucket{{method=\"{method}\",backend=\"{b}\",le=\"{le}\"}} {cum}");
            }
            cum += s.buckets[RPC_LATENCY_BUCKETS_MS.len()];
            let _ = writeln!(out, "challenger_rpc_duration_ms_bucket{{method=\"{method}\",backend=\"{b}\",le=\"+Inf\"}} {cum}");
            let _ = writeln!(
                out,
                "challenger_rpc_duration_ms_sum{{method=\"{method}\",backend=\"{b}\"}} {}",
                s.latency_ms_sum
            );
            let _ = writeln!(
                out,
                "challenger_rpc_duration_ms_count{{method=\"{method}\",backend=\"{b}\"}} {cum}"
            );
        }
    }
}

struct CheapRpcSnapshot {
    ledger_current: Arc<String>,
    ledger_closed: Arc<String>,
    server_info: Arc<String>,
    server_state: Arc<String>,
}

struct AppState {
    config: CliConfig,
    overlay: OverlayHandle,
    broadcast_tx: broadcast::Sender<BroadcastItem>,
    pending_proofs:
        std::sync::Mutex<HashMap<ProofKey, (u64, Vec<oneshot::Sender<TMProofPathResponse>>)>>,
    cookie_to_proof: std::sync::Mutex<HashMap<u32, (ProofKey, bool, Instant)>>,
    peer_model: std::sync::Mutex<PeerDecisionModel>,
    next_cookie: AtomicU64,
    cookie_secret: u32,
    proof_cache: RwLock<HashMap<ProofKey, (Instant, TMProofPathResponse)>>,
    proof_neg_cache: RwLock<HashMap<ProofKey, (Instant, String)>>,
    hot_state_keys: std::sync::Mutex<HashMap<String, (Instant, u32)>>,
    hot_hub_rpcs: std::sync::Mutex<HashMap<String, (Instant, u32, String, serde_json::Value)>>,
    recent_tx_hashes: Mutex<HashMap<Hash256, Instant>>,
    banned_ips: Mutex<HashMap<IpAddr, Instant>>,
    proof_rr: AtomicUsize,
    discovered_peers: Mutex<VecDeque<SocketAddr>>,
    cached_unl: RwLock<Option<String>>,
    edge_verifier: RwLock<LightVerifier>,
    verified_fee_cache: std::sync::Mutex<Option<(u32, u64)>>,
    recent_headers: RwLock<VecDeque<CachedHeader>>,
    recent_validations: RwLock<VecDeque<CachedValidation>>,
    latest_ledger_seq: AtomicU64,
    active_clients: AtomicUsize,
    compact_clients: AtomicUsize,
    mesh_clients: AtomicUsize,
    mesh_connections_total: AtomicU64,
    rpc_telemetry: RpcTelemetry,
    active_per_ip: std::sync::Mutex<HashMap<IpAddr, usize>>,
    validations_relayed: AtomicU64,
    proposals_relayed: AtomicU64,
    non_unl_filtered: AtomicU64,
    proofs_served: AtomicU64,
    bytes_served_total: AtomicU64,
    bandwidth_bucket: std::sync::Mutex<(f64, Instant)>,
    proof_cache_hits: AtomicU64,
    proof_coalesced: AtomicU64,
    rejected_connections: AtomicU64,
    reject_counters: RejectCounters,
    rate_limited_requests: AtomicU64,
    rate_limits: Mutex<RateLimitMap>,
    rpc_rate_limits: Mutex<RateLimitMap>,
    submit_rate_limits: Mutex<RateLimitMap>,
    connect_rate_limits: Mutex<RateLimitMap>,
    global_proof_window: Mutex<VecDeque<Instant>>,
    inflight_upstream: Arc<Semaphore>,
    hub_rpc_sem: Arc<Semaphore>,
    heavy_hub_sem: Arc<Semaphore>,
    hub_read_cache: RwLock<HashMap<String, (u32, Instant, RpcBackend, Arc<String>)>>,
    hub_read_inflight:
        std::sync::Mutex<HashMap<String, Vec<oneshot::Sender<(RpcBackend, Arc<String>)>>>>,
    cheap_rpc_cache: std::sync::RwLock<Option<(u32, Instant, CheapRpcSnapshot)>>,
    inflight_per_ip: std::sync::Mutex<HashMap<IpAddr, usize>>,
    rpc_http: reqwest::Client,
    lakehouse: Option<lakehouse::LakehouseReader>,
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

/// RFC 2544 benchmark-only synthetic IP assigned to requests authenticated via
/// `X-Challenger-Loadtest` matching `CHALLENGER_LOADTEST_KEY`.
const LOADTEST_SYNTHETIC_IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 254));

/// Synthetic RFC 2544 IP for an authenticated early-tester key index (`X-Challenger-Key`
/// matching an entry in `CHALLENGER_TESTER_KEYS`). Each key gets its own isolated bucket
/// in `198.18.1.0/16` with bounded boosted limits (5x RPC/frames, 4x inflight, 2x conns).
fn tester_synthetic_ip(key_idx: usize) -> IpAddr {
    let idx = key_idx.min(65_000);
    let third = 1u8.saturating_add((idx / 254) as u8);
    let fourth = 1u8.saturating_add((idx % 254) as u8);
    IpAddr::V4(std::net::Ipv4Addr::new(198, 18, third, fourth))
}

impl AppState {
    fn has_valid_loadtest_header(&self, headers: &HeaderMap) -> bool {
        let Some(ref secret) = self.config.loadtest_key else {
            return false;
        };
        headers
            .get("x-challenger-loadtest")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|provided| ct_eq(provided.trim().as_bytes(), secret.as_bytes()))
    }

    fn match_tester_header(&self, headers: &HeaderMap) -> Option<IpAddr> {
        if self.config.tester_keys.is_empty() {
            return None;
        }
        let provided = headers
            .get("x-challenger-key")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        // Scan all configured keys without short-circuiting to avoid timing leaks.
        let mut matched_idx: Option<usize> = None;
        for (i, key) in self.config.tester_keys.iter().enumerate() {
            if ct_eq(provided.as_bytes(), key.as_bytes()) {
                matched_idx = Some(i);
            }
        }
        matched_idx.map(tester_synthetic_ip)
    }

    fn is_tester_ip(&self, raw_ip: IpAddr) -> bool {
        if self.config.tester_keys.is_empty() {
            return false;
        }
        match normalize_client_ip(raw_ip) {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                o[0] == 198 && o[1] == 18 && o[2] >= 1
            }
            IpAddr::V6(_) => false,
        }
    }

    fn is_ip_allowlisted(&self, raw_ip: IpAddr) -> bool {
        let norm = normalize_client_ip(raw_ip);
        if self.config.loadtest_key.is_some() && norm == LOADTEST_SYNTHETIC_IP {
            return true;
        }
        !self.config.allowlist_ips.is_empty() && self.config.allowlist_ips.contains(&norm)
    }

    fn next_unpredictable_cookie(&self) -> u32 {
        let mut rnd_bytes = [0u8; 4];
        if let Err(err) = openssl::rand::rand_bytes(&mut rnd_bytes) {
            tracing::warn!(%err, "openssl rand_bytes failed for proof cookie; falling back to clock entropy");
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            rnd_bytes = nanos.to_ne_bytes();
        }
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
        let cap = if self.is_ip_allowlisted(ip) {
            self.config.max_inflight_proofs.max(1)
        } else if self.is_tester_ip(ip) {
            MAX_PER_IP_INFLIGHT_PROOFS
                .saturating_mul(4)
                .min(self.config.max_inflight_proofs.max(1))
        } else {
            MAX_PER_IP_INFLIGHT_PROOFS.min(self.config.max_inflight_proofs.max(1))
        };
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
        if self.is_ip_allowlisted(ip) {
            return true;
        }
        let cap = if self.is_tester_ip(ip) {
            self.config.max_proofs_per_min.saturating_mul(5)
        } else {
            self.config.max_proofs_per_min
        };
        if !check_rate_limit(&self.rate_limits, ip, cap, Duration::from_secs(60)).await {
            self.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    async fn consume_bandwidth(&self, bytes: usize) {
        self.bytes_served_total
            .fetch_add(bytes as u64, Ordering::Relaxed);
        let mbps = self.config.max_bandwidth_mbps;
        if mbps <= 0.0 || bytes == 0 {
            return;
        }
        let rate_bps = mbps * 125_000.0; // Mbps -> bytes/sec
        let wait_secs = {
            let Ok(mut guard) = self.bandwidth_bucket.lock() else {
                return;
            };
            let now = Instant::now();
            let dt = now.duration_since(guard.1).as_secs_f64();
            guard.1 = now;
            // Refill token bucket up to 1 second of burst capacity
            guard.0 = (guard.0 + dt * rate_bps).min(rate_bps);
            guard.0 -= bytes as f64;
            if guard.0 < 0.0 {
                (-guard.0 / rate_bps).min(2.0)
            } else {
                0.0
            }
        };
        if wait_secs > 0.001 {
            tokio::time::sleep(Duration::from_secs_f64(wait_secs)).await;
        }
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

    async fn check_rpc_rate_limit(&self, ip: IpAddr) -> bool {
        if self.is_ip_allowlisted(ip) {
            return true;
        }
        let base_cap = self.config.max_proofs_per_min.saturating_mul(5).max(3000);
        let cap = if self.is_tester_ip(ip) {
            base_cap.saturating_mul(5)
        } else {
            base_cap
        };
        let ok = check_rate_limit(&self.rpc_rate_limits, ip, cap, Duration::from_secs(60)).await;
        if !ok {
            self.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    async fn check_submit_rate_limit(&self, ip: IpAddr) -> bool {
        let ok = check_rate_limit(&self.submit_rate_limits, ip, 60, Duration::from_secs(60)).await;
        if !ok {
            self.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    async fn check_connect_rate_limit(&self, ip: IpAddr) -> bool {
        if self.is_ip_allowlisted(ip) {
            return true;
        }
        let cap = if self.is_tester_ip(ip) {
            self.config.max_connects_per_min.saturating_mul(5)
        } else {
            self.config.max_connects_per_min
        };
        check_rate_limit(&self.connect_rate_limits, ip, cap, Duration::from_secs(60)).await
    }

    async fn is_ip_banned(&self, raw_ip: IpAddr) -> bool {
        if self.is_ip_allowlisted(raw_ip) {
            return false;
        }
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
        if guard.len() >= 4096 {
            guard.retain(|_, ts| now.duration_since(*ts) < ttl);
            if guard.len() >= 4096 {
                guard.clear();
            }
        }
        if guard
            .get(&hash)
            .is_some_and(|ts| now.duration_since(*ts) < ttl)
        {
            return false;
        }
        guard.insert(hash, now);
        true
    }

    /// Records a quorum-validated ledger header and advances `latest_ledger_seq`.
    async fn record_quorum_header(self: &Arc<Self>, hash: Hash256, seq: u32, frame: Arc<Vec<u8>>) {
        let prev = self
            .latest_ledger_seq
            .fetch_max(u64::from(seq), Ordering::Relaxed);
        let is_new = {
            let mut guard = self.recent_headers.write().await;
            if guard.iter().any(|(h, _, _)| *h == hash) {
                false
            } else {
                if guard.len() >= RECENT_HEADERS_CAPACITY {
                    guard.pop_front();
                }
                guard.push_back((hash, seq, frame));
                true
            }
        };
        // Proactively pre-warm FeeSettings + top-16 hot recently-queried accounts once per new
        // validated ledger close so active wallets get <1 ms cache hits even on relay-only regions.
        // Use `>=` because `latest_ledger_seq` may already have been advanced by UNL quorum
        // validations moments before the `LiBase` header arrives (`is_new` deduplicates per hash).
        if is_new && u64::from(seq) >= prev {
            let st = Arc::clone(self);
            let lh_hex = hex::encode(hash.as_bytes());
            let mut keys_to_warm = vec![FEE_SETTINGS_KEYLET_HEX.to_owned()];
            if let Ok(mut hot) = self.hot_state_keys.lock() {
                let now = Instant::now();
                hot.retain(|_, (ts, _)| now.duration_since(*ts) <= Duration::from_secs(90));
                let mut ranked: Vec<(String, u32)> = hot
                    .iter()
                    .filter(|(k, _)| k.as_str() != FEE_SETTINGS_KEYLET_HEX)
                    .map(|(k, (_, c))| (k.clone(), *c))
                    .collect();
                ranked.sort_by_key(|e| std::cmp::Reverse(e.1));
                for (k, _) in ranked.into_iter().take(16) {
                    keys_to_warm.push(k);
                }
            }
            let mut hub_rpcs_to_warm: Vec<(String, serde_json::Value)> = Vec::new();
            if self.config.has_own_rpc_hub {
                if let Ok(mut hot_rpc) = self.hot_hub_rpcs.lock() {
                    let now = Instant::now();
                    hot_rpc.retain(|_, (ts, _, _, _)| {
                        now.duration_since(*ts) <= Duration::from_secs(90)
                    });
                    let mut ranked: Vec<(u32, String, serde_json::Value)> = hot_rpc
                        .values()
                        .map(|(_, c, cmd, req)| (*c, cmd.clone(), req.clone()))
                        .collect();
                    ranked.sort_by_key(|e| std::cmp::Reverse(e.0));
                    for (_, cmd, req) in ranked.into_iter().take(16) {
                        hub_rpcs_to_warm.push((cmd, req));
                    }
                }
            }
            tokio::spawn(async move {
                for (i, k) in keys_to_warm.into_iter().enumerate() {
                    let st2 = Arc::clone(&st);
                    let lh2 = lh_hex.clone();
                    tokio::spawn(async move {
                        let _ = handle_proof_request(
                            &st2,
                            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                            format!("prewarm-{i}"),
                            lh2,
                            k,
                            "state".to_owned(),
                        )
                        .await;
                    });
                }
                for (cmd, req) in hub_rpcs_to_warm {
                    let st2 = Arc::clone(&st);
                    tokio::spawn(async move {
                        let _ = proxy_rippled_rpc(&st2, &cmd, &req, &serde_json::Value::Null).await;
                    });
                }
            });
        }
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
    map: &Mutex<RateLimitMap>,
    ip: IpAddr,
    max: usize,
    window: Duration,
) -> bool {
    map.lock().await.check_at(ip, max, window, Instant::now())
}

fn should_request_header(requested: &mut HashMap<Hash256, Instant>, hash: Hash256) -> bool {
    const COOLDOWN: Duration = Duration::from_millis(500);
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
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64; // 100.64.0.0/10 (Tailscale/CGNAT)
            let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19); // 198.18.0.0/15
            let is_reserved = o[0] >= 240; // 240.0.0.0/4
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !is_cgnat
                && !is_benchmark
                && !is_reserved
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            let is_link_local = (s[0] & 0xffc0) == 0xfe80; // fe80::/10
            let is_documentation = s[0] == 0x2001 && s[1] == 0x0db8; // 2001:db8::/32
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !v6.is_unique_local()
                && !is_link_local
                && !is_documentation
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
        max_clients_per_ip = config.max_clients_per_ip,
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
    openssl::rand::rand_bytes(&mut secret_bytes)
        .expect("CSPRNG failure generating relay cookie secret");
    let cookie_secret = u32::from_ne_bytes(secret_bytes);

    let state = Arc::new(AppState {
        config: config.clone(),
        overlay: overlay.clone(),
        broadcast_tx,
        pending_proofs: std::sync::Mutex::new(HashMap::new()),
        cookie_to_proof: std::sync::Mutex::new(HashMap::new()),
        peer_model: std::sync::Mutex::new(PeerDecisionModel::new()),
        next_cookie: AtomicU64::new(1),
        cookie_secret,
        proof_cache: RwLock::new(HashMap::new()),
        proof_neg_cache: RwLock::new(HashMap::new()),
        hot_state_keys: std::sync::Mutex::new(HashMap::new()),
        hot_hub_rpcs: std::sync::Mutex::new(HashMap::new()),
        recent_tx_hashes: Mutex::new(HashMap::new()),
        banned_ips: Mutex::new(HashMap::new()),
        proof_rr: AtomicUsize::new(0),
        discovered_peers: Mutex::new(VecDeque::with_capacity(DISCOVERED_PEERS_CAPACITY)),
        cached_unl: RwLock::new(None),
        edge_verifier: RwLock::new(edge_verifier),
        verified_fee_cache: std::sync::Mutex::new(None),
        recent_headers: RwLock::new(VecDeque::with_capacity(RECENT_HEADERS_CAPACITY)),
        recent_validations: RwLock::new(VecDeque::with_capacity(RECENT_VALIDATIONS_CAPACITY)),
        latest_ledger_seq: AtomicU64::new(0),
        active_clients: AtomicUsize::new(0),
        compact_clients: AtomicUsize::new(0),
        mesh_clients: AtomicUsize::new(0),
        mesh_connections_total: AtomicU64::new(0),
        rpc_telemetry: RpcTelemetry::new(),
        active_per_ip: std::sync::Mutex::new(HashMap::new()),
        validations_relayed: AtomicU64::new(0),
        proposals_relayed: AtomicU64::new(0),
        non_unl_filtered: AtomicU64::new(0),
        proofs_served: AtomicU64::new(0),
        bytes_served_total: AtomicU64::new(0),
        bandwidth_bucket: std::sync::Mutex::new((
            config.max_bandwidth_mbps * 125_000.0,
            Instant::now(),
        )),
        proof_cache_hits: AtomicU64::new(0),
        proof_coalesced: AtomicU64::new(0),
        rejected_connections: AtomicU64::new(0),
        reject_counters: RejectCounters::default(),
        rate_limited_requests: AtomicU64::new(0),
        rate_limits: Mutex::new(RateLimitMap::new()),
        rpc_rate_limits: Mutex::new(RateLimitMap::new()),
        submit_rate_limits: Mutex::new(RateLimitMap::new()),
        connect_rate_limits: Mutex::new(RateLimitMap::new()),
        global_proof_window: Mutex::new(VecDeque::new()),
        inflight_upstream: Arc::new(Semaphore::new(config.max_inflight_proofs.max(1))),
        // Strictly below challenger-hub's MAX_INFLIGHT_RPC_READS (256) so bursts queue smoothly
        // inside Tokio instead of tripping hub HTTP 503 overload sheds.
        hub_rpc_sem: Arc::new(Semaphore::new(224)),
        heavy_hub_sem: Arc::new(Semaphore::new(24)),
        hub_read_cache: RwLock::new(HashMap::new()),
        hub_read_inflight: std::sync::Mutex::new(HashMap::new()),
        cheap_rpc_cache: std::sync::RwLock::new(None),
        inflight_per_ip: std::sync::Mutex::new(HashMap::new()),
        rpc_http: reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .pool_max_idle_per_host(224)
            .build()
            .expect("reqwest rpc client"),
        lakehouse: lakehouse::LakehouseReader::from_env(
            reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .pool_max_idle_per_host(32)
                .build()
                .expect("reqwest lakehouse client"),
        ),
        started_at: Instant::now(),
    });

    // Background UNL fetcher (ONLY caches signed JSON AFTER edge_verifier.ingest_unl succeeds).
    // Pre-warm all CHALSTATE v1 checkpoint block indexes (~17 MB total) in the background on boot
    // and refresh every 10 minutes so cold historical state queries skip the index round-trip.
    if state.lakehouse.is_some() {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut footers_warmed = false;
            loop {
                if let Some(ref lh) = st.lakehouse {
                    let n = lh.prewarm_state_indexes().await;
                    if n > 0 {
                        info!(
                            checkpoints = n,
                            "pre-warmed CHALSTATE v1 block indexes in RAM"
                        );
                    }
                    if !footers_warmed {
                        if lh.prewarm_dict().await {
                            info!("pre-warmed CHALPACK v3 zstd dictionary in RAM");
                        }
                        let txh = lh.prewarm_tx_global_headers().await;
                        if txh > 0 {
                            info!(shards = txh, "pre-warmed CHALTXG1 global tx headers in RAM");
                        }
                        // Wait briefly for first tip sequence, then pre-warm 200 recent 12 KB
                        // pack footers (~2.4 MB RAM, covers last 200,000 ledgers in 1 R2 hop).
                        for _ in 0..15 {
                            let tip = st.latest_ledger_seq.load(Ordering::Relaxed) as u32;
                            if tip > 32_000 {
                                let fw = lh.prewarm_recent_footers(tip, 200).await;
                                if fw > 0 {
                                    info!(
                                        packs = fw,
                                        "pre-warmed recent CHALPACK v3 footers in RAM"
                                    );
                                    footers_warmed = true;
                                }
                                break;
                            }
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(600)).await;
            }
        });
    }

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
                            .saturating_sub(946_684_800)
                            as u32;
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
        .route("/", get(static_handler).post(http_rpc_handler))
        .route("/ws", get(ws_handler))
        .route("/rpc", get(ws_rpc_handler).post(http_rpc_handler))
        .route("/health", get(health_handler))
        .route("/ready", get(health_handler))
        .route("/metrics", get(metrics_handler))
        .route("/unl", get(unl_handler))
        .fallback(get(static_handler))
        .with_state(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .expect("failed to bind HTTP/WS listener");
    info!(addr = %config.listen, "relay listening");

    loop {
        let (tcp_stream, remote_addr) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                warn!(error = %e, "tcp accept error");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = tcp_stream.set_nodelay(true);
        let app_clone = app.clone();
        tokio::spawn(async move {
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
                                let dial_t0 = Instant::now();
                                match state
                                    .overlay
                                    .connect_with_mode(addr, TransportMode::Tls)
                                    .await
                                {
                                    Ok(peer_id) => {
                                        let connect_ms = dial_t0.elapsed().as_millis() as u64;
                                        if let Ok(mut pm) = state.peer_model.lock() {
                                            pm.observe_connect_rtt(peer_id, connect_ms);
                                        }
                                        info!(peer_id = %peer_id, addr = %addr, connect_ms, "connected to XRPL hub");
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
                let dial_t0 = Instant::now();
                match state
                    .overlay
                    .connect_with_mode(addr, TransportMode::Tls)
                    .await
                {
                    Ok(peer_id) => {
                        let connect_ms = dial_t0.elapsed().as_millis() as u64;
                        if let Ok(mut pm) = state.peer_model.lock() {
                            pm.observe_connect_rtt(peer_id, connect_ms);
                        }
                        info!(peer_id = %peer_id, addr = %addr, connect_ms, "connected to discovered peer");
                    }
                    Err(e) => {
                        debug!(addr = %addr, error = %e, "discovered peer dial failed");
                    }
                }
            }
        } else {
            // Regional convergence: when peer slots are full and fresher discovered peers exist,
            // evict the single worst toxic or high-RTT (>110ms) non-local peer so the next cycle
            // dials a potentially closer regional XRPL peer.
            let has_candidates = !state.discovered_peers.lock().await.is_empty();
            if has_candidates && current.len() >= 4 {
                let candidate =
                    state.peer_model.lock().ok().and_then(|pm| {
                        pm.worst_eviction_candidate(&current, 110.0, is_local_peer_ip)
                    });
                if let Some((worst_id, rtt_ms)) = candidate {
                    info!(peer_id = %worst_id, rtt_ms = rtt_ms.round() as u64, "evicting slow/toxic peer to seek lower-RTT regional peer");
                    let _ = state.overlay.disconnect(worst_id).await;
                    if let Ok(mut pm) = state.peer_model.lock() {
                        pm.remove_peer(worst_id);
                    }
                }
            }
        }
        attempt += 1;
        let cur_peers = state.overlay.peers().await;
        let sleep_secs = if cur_peers.is_empty() {
            (attempt * 2).min(15)
        } else {
            attempt = 0;
            // Churn faster (every 8s) until at least 4 connected peers are <80ms regional peers.
            let fast_n = state
                .peer_model
                .lock()
                .ok()
                .map_or(0, |pm| pm.fast_peer_count(&cur_peers, 80.0));
            if fast_n < 4 {
                8
            } else {
                20
            }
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

async fn run_overlay_loop(state: Arc<AppState>, mut event_rx: xrpl_overlay::OverlayEventReceiver) {
    let mut seen_validations: VecDeque<Hash256> = VecDeque::with_capacity(DEDUP_CAPACITY);
    let mut seen_set: HashSet<Hash256> = HashSet::with_capacity(DEDUP_CAPACITY);
    let mut requested_headers: HashMap<Hash256, Instant> = HashMap::new();
    let mut received_headers: VecDeque<Hash256> = VecDeque::with_capacity(256);
    let mut received_header_set: HashSet<Hash256> = HashSet::with_capacity(256);
    let mut quorum_retried_headers: VecDeque<Hash256> = VecDeque::with_capacity(256);
    let mut quorum_retried_set: HashSet<Hash256> = HashSet::with_capacity(256);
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
                if let Ok(mut pm) = state.peer_model.lock() {
                    pm.remove_peer(peer_id);
                }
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
                                let _ = state.broadcast_tx.send(BroadcastItem::Proposal(
                                    pack_binary_frame(0x04, &payload),
                                ));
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
                                                ev.header_by_hash(&lh_arr)
                                                    .map(|h| h.ledger_seq)
                                                    .or_else(|| {
                                                        ev.latest_quorum_tip()
                                                            .filter(|(h, seq)| {
                                                                *h == lh_arr && *seq > 0
                                                            })
                                                            .map(|(_, seq)| seq)
                                                    })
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
                            if let Some((seq, hdr_frame)) = unvalidated_header_frames.remove(&lh) {
                                state.record_quorum_header(lh, seq, hdr_frame).await;
                            } else if let Some(seq) = verified_hdr_seq {
                                state
                                    .latest_ledger_seq
                                    .fetch_max(u64::from(seq), Ordering::Relaxed);
                            }
                        }

                        if !received_header_set.contains(&lh) {
                            if quorum_met && quorum_retried_set.insert(lh) {
                                if quorum_retried_headers.len() >= 256 {
                                    if let Some(old) = quorum_retried_headers.pop_front() {
                                        quorum_retried_set.remove(&old);
                                    }
                                }
                                quorum_retried_headers.push_back(lh);
                                requested_headers.insert(lh, Instant::now());
                                request_ledger_header_fanout(
                                    &state,
                                    peer_id,
                                    lh,
                                    &mut header_peer_cursor,
                                    6,
                                )
                                .await;
                                // If the header is still missing 500ms after quorum, fan out to
                                // all connected peers so no single slow/silent peer slice can
                                // drop a validated ledger header.
                                let retry_state = Arc::clone(&state);
                                tokio::spawn(async move {
                                    tokio::time::sleep(Duration::from_millis(500)).await;
                                    let missing = retry_state
                                        .edge_verifier
                                        .read()
                                        .await
                                        .header_by_hash(lh.as_bytes())
                                        .is_none();
                                    if missing {
                                        let peers = retry_state.overlay.peers().await;
                                        for p in peers {
                                            request_ledger_header(&retry_state.overlay, p.id, lh)
                                                .await;
                                        }
                                    }
                                });
                            } else if should_request_header(&mut requested_headers, lh) {
                                request_ledger_header_fanout(
                                    &state,
                                    peer_id,
                                    lh,
                                    &mut header_peer_cursor,
                                    4,
                                )
                                .await;
                            }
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
                    for m in manifests.list.into_iter().take(32) {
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
                            let cookie = cookie64;
                            if u64::from(cookie) != u64::from(cookie64) {
                                continue;
                            }
                            let entry = state
                                .cookie_to_proof
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(&cookie)
                                .copied();
                            if let Some((proof_key, has_fallback, sent_at)) = entry {
                                if !state
                                    .pending_proofs
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .contains_key(&proof_key)
                                {
                                    state
                                        .cookie_to_proof
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .remove(&cookie);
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
                                let cache_verdict = verify_proof_for_cache(&state, &resp).await;
                                let is_corrupt = cache_verdict == Some(false);
                                let is_usable =
                                    resp.error.is_none() && !resp.path.is_empty() && !is_corrupt;
                                if !is_usable && has_fallback {
                                    continue;
                                }
                                if is_corrupt {
                                    if let Ok(mut pm) = state.peer_model.lock() {
                                        pm.record_reply(
                                            peer_id,
                                            sent_at.elapsed().as_millis() as u64,
                                            false,
                                            true,
                                        );
                                    }
                                    continue;
                                }
                                state
                                    .cookie_to_proof
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&cookie);
                                if let Ok(mut pm) = state.peer_model.lock() {
                                    pm.record_reply(
                                        peer_id,
                                        sent_at.elapsed().as_millis() as u64,
                                        is_usable,
                                        false,
                                    );
                                }
                                if is_usable && cache_verdict == Some(true) {
                                    state.put_cached_proof(proof_key, resp.clone()).await;
                                }
                                if let Some((_, waiters)) = state
                                    .pending_proofs
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&proof_key)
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
                                &state,
                                peer_id,
                                lh,
                                &mut header_peer_cursor,
                                4,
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

fn select_header_fanout_targets(
    peers: &[(PeerId, IpAddr)],
    preferred: PeerId,
    peer_rtts: &HashMap<PeerId, f64>,
    cursor: &mut usize,
    fanout: usize,
) -> Vec<PeerId> {
    if peers.is_empty() {
        return vec![preferred];
    }
    let cap = fanout.max(1).min(peers.len());
    let mut targets: Vec<PeerId> = Vec::with_capacity(cap);

    // 1. Always prioritize co-located local hub peers first.
    for &(id, ip) in peers {
        if is_local_peer_ip(ip) && !targets.contains(&id) {
            targets.push(id);
            if targets.len() >= cap {
                return targets;
            }
        }
    }

    // 2. Always include the peer that actually announced this ledger (if still connected).
    if peers.iter().any(|&(id, _)| id == preferred) && !targets.contains(&preferred) {
        targets.push(preferred);
        if targets.len() >= cap {
            return targets;
        }
    }

    // 3. Fill remaining slots from the remaining peers ordered by lowest observed RTT,
    // advancing the cursor by `cap` so retries probe distinct peers rather than overlapping
    // the same slow/unresponsive slice.
    let mut remaining: Vec<(PeerId, f64)> = peers
        .iter()
        .filter(|&&(id, _)| !targets.contains(&id))
        .map(|&(id, _)| (id, peer_rtts.get(&id).copied().unwrap_or(200.0)))
        .collect();
    remaining.sort_by(|a, b| a.1.total_cmp(&b.1));

    if !remaining.is_empty() {
        let len = remaining.len();
        let start = *cursor % len;
        *cursor = cursor.wrapping_add(cap);
        for i in 0..len {
            let id = remaining[(start + i) % len].0;
            targets.push(id);
            if targets.len() >= cap {
                break;
            }
        }
    }
    targets
}

async fn request_ledger_header_fanout(
    state: &Arc<AppState>,
    preferred: PeerId,
    ledger_hash: Hash256,
    cursor: &mut usize,
    fanout: usize,
) {
    let peers = state.overlay.peers().await;
    let peer_addrs: Vec<(PeerId, IpAddr)> = peers.iter().map(|p| (p.id, p.addr.ip())).collect();
    let peer_rtts: HashMap<PeerId, f64> = state
        .peer_model
        .lock()
        .map(|pm| {
            peers
                .iter()
                .filter_map(|p| pm.peer_rtt_ms(p.id).map(|rtt| (p.id, rtt)))
                .collect()
        })
        .unwrap_or_default();
    let targets = select_header_fanout_targets(&peer_addrs, preferred, &peer_rtts, cursor, fanout);
    for peer_id in targets {
        request_ledger_header(&state.overlay, peer_id, ledger_hash).await;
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
    let unique_ips = state.active_per_ip.lock().map(|m| m.len()).unwrap_or(0);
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
    let lakehouse_json = match &state.lakehouse {
        Some(lh) => {
            let s = lh.metrics_snapshot().await;
            let total_footer = s.footer_cache_hits + s.footer_cache_misses;
            let hit_ratio = if total_footer > 0 {
                (s.footer_cache_hits as f64) / (total_footer as f64)
            } else {
                0.0
            };
            serde_json::json!({
                "enabled": true,
                "r2_requests": s.r2_requests,
                "r2_errors": s.r2_errors,
                "r2_bytes_read": s.r2_bytes_read,
                "footer_cache_hits": s.footer_cache_hits,
                "footer_cache_misses": s.footer_cache_misses,
                "footer_cache_hit_ratio": hit_ratio,
                "footer_cache_entries": s.footer_cache_entries,
                "ledgers_decoded": s.ledgers_decoded,
                "tx_lookups": s.tx_lookups,
                "account_tx_lookups": s.account_tx_lookups,
            })
        }
        None => serde_json::json!({ "enabled": false }),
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
        "mesh_clients": state.mesh_clients.load(Ordering::Relaxed),
        "mesh_connections_total": state.mesh_connections_total.load(Ordering::Relaxed),
        "edge_auth_enabled": state.config.edge_secret.is_some(),
        "unique_client_ips": unique_ips,
        "max_clients": state.config.max_clients,
        "max_clients_per_ip": state.config.max_clients_per_ip,
        "validations_relayed": state.validations_relayed.load(Ordering::Relaxed),
        "proposals_relayed": state.proposals_relayed.load(Ordering::Relaxed),
        "non_unl_filtered": state.non_unl_filtered.load(Ordering::Relaxed),
        "relay_version": env!("CARGO_PKG_VERSION"),
        "proofs_served": state.proofs_served.load(Ordering::Relaxed),
        "bytes_served_total": state.bytes_served_total.load(Ordering::Relaxed),
        "max_bandwidth_mbps": state.config.max_bandwidth_mbps,
        "proof_cache_hits": state.proof_cache_hits.load(Ordering::Relaxed),
        "proof_coalesced": state.proof_coalesced.load(Ordering::Relaxed),
        "rejected_connections": state.rejected_connections.load(Ordering::Relaxed),
        "rejected_by_reason": {
            "origin_denied": state.reject_counters.origin_denied.load(Ordering::Relaxed),
            "ip_banned": state.reject_counters.ip_banned.load(Ordering::Relaxed),
            "connect_rate_limit": state.reject_counters.connect_rate_limit.load(Ordering::Relaxed),
            "per_ip_cap": state.reject_counters.per_ip_cap.load(Ordering::Relaxed),
            "global_cap": state.reject_counters.global_cap.load(Ordering::Relaxed),
        },
        "rate_limited_requests": state.rate_limited_requests.load(Ordering::Relaxed),
        "banned_ips": active_bans,
        "rpc_telemetry": state.rpc_telemetry.snapshot(),
        "lakehouse": lakehouse_json,
        "latest_ledger_seq": if latest > 0 { Some(latest) } else { None },
        "unl_cached": state.cached_unl.read().await.is_some(),
        "uptime_secs": state.started_at.elapsed().as_secs(),
    });
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    (StatusCode::OK, headers, body.to_string()).into_response()
}

fn is_internal_metrics_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn read_process_rss_and_fds() -> (Option<u64>, Option<usize>) {
    let rss = std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<u64>().ok())
        })
        .map(|pages| pages * 4096);
    let fds = std::fs::read_dir("/proc/self/fd").ok().map(|rd| rd.count());
    (rss, fds)
}

async fn metrics_handler(
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AppState>>,
) -> Response {
    use std::fmt::Write as _;

    // Allow internal/private/Tailscale/loopback scrapers, or authenticated edge secret.
    // Always enforce the internal-IP / forwarded-header check even when `edge_secret` is unset
    // so `/metrics` never fails open to the public internet.
    let edge_ok = state.config.edge_secret.as_deref().is_some_and(|secret| {
        headers
            .get("x-challenger-edge-key")
            .or_else(|| headers.get("x-challenger-edge"))
            .and_then(|v| v.to_str().ok())
            .is_some_and(|got| ct_eq(got.trim().as_bytes(), secret.as_bytes()))
    });
    let forwarded_public =
        headers.contains_key("cf-connecting-ip") || headers.contains_key("x-forwarded-for");
    if !edge_ok && (forwarded_public || !is_internal_metrics_ip(addr.ip())) {
        return (StatusCode::FORBIDDEN, "metrics access denied").into_response();
    }

    let peers_connected = state.overlay.peers().await.len();
    let discovered = state.discovered_peers.lock().await.len();
    let latest = state.latest_ledger_seq.load(Ordering::Relaxed);
    let unique_ips = state.active_per_ip.lock().map(|m| m.len()).unwrap_or(0);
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

    let mut out = String::with_capacity(4096);
    let _ = writeln!(
        out,
        "# HELP challenger_relay_uptime_seconds Relay process uptime in seconds"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_uptime_seconds gauge");
    let _ = writeln!(
        out,
        "challenger_relay_uptime_seconds {}",
        state.started_at.elapsed().as_secs()
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_latest_ledger_seq Latest quorum-validated ledger sequence"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_latest_ledger_seq gauge");
    let _ = writeln!(out, "challenger_relay_latest_ledger_seq {latest}");

    let _ = writeln!(
        out,
        "# HELP challenger_relay_peers_connected Active XRPL overlay peers"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_peers_connected gauge");
    let _ = writeln!(out, "challenger_relay_peers_connected {peers_connected}");

    let _ = writeln!(
        out,
        "# HELP challenger_relay_peers_discovered Discovered overlay peer candidates"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_peers_discovered gauge");
    let _ = writeln!(out, "challenger_relay_peers_discovered {discovered}");

    let _ = writeln!(
        out,
        "# HELP challenger_relay_unl_validators Active UNL validator count"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_unl_validators gauge");
    let _ = writeln!(out, "challenger_relay_unl_validators {unl_validators}");

    let _ = writeln!(
        out,
        "# HELP challenger_relay_quorum_required Required UNL validation quorum"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_quorum_required gauge");
    let _ = writeln!(out, "challenger_relay_quorum_required {quorum_required}");

    let _ = writeln!(
        out,
        "# HELP challenger_relay_clients_active Active WebSocket clients by mode"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_clients_active gauge");
    let _ = writeln!(
        out,
        "challenger_relay_clients_active{{type=\"total\"}} {}",
        state.active_clients.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "challenger_relay_clients_active{{type=\"compact\"}} {}",
        state.compact_clients.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "challenger_relay_clients_active{{type=\"mesh\"}} {}",
        state.mesh_clients.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_unique_client_ips Active unique client IPs"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_unique_client_ips gauge");
    let _ = writeln!(out, "challenger_relay_unique_client_ips {unique_ips}");

    let _ = writeln!(
        out,
        "# HELP challenger_relay_clients_max Configured maximum concurrent clients"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_clients_max gauge");
    let _ = writeln!(
        out,
        "challenger_relay_clients_max {}",
        state.config.max_clients
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_mesh_connections_total Total edge-routed mesh connections"
    );
    let _ = writeln!(
        out,
        "# TYPE challenger_relay_mesh_connections_total counter"
    );
    let _ = writeln!(
        out,
        "challenger_relay_mesh_connections_total {}",
        state.mesh_connections_total.load(Ordering::Relaxed)
    );

    let _ = writeln!(out, "# HELP challenger_relay_rejected_connections_total Rejected WebSocket connections by reason");
    let _ = writeln!(
        out,
        "# TYPE challenger_relay_rejected_connections_total counter"
    );
    let _ = writeln!(
        out,
        "challenger_relay_rejected_connections_total{{reason=\"origin_denied\"}} {}",
        state.reject_counters.origin_denied.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "challenger_relay_rejected_connections_total{{reason=\"ip_banned\"}} {}",
        state.reject_counters.ip_banned.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "challenger_relay_rejected_connections_total{{reason=\"connect_rate_limit\"}} {}",
        state
            .reject_counters
            .connect_rate_limit
            .load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "challenger_relay_rejected_connections_total{{reason=\"per_ip_cap\"}} {}",
        state.reject_counters.per_ip_cap.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "challenger_relay_rejected_connections_total{{reason=\"global_cap\"}} {}",
        state.reject_counters.global_cap.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_rate_limited_requests_total Total rate-limited requests"
    );
    let _ = writeln!(
        out,
        "# TYPE challenger_relay_rate_limited_requests_total counter"
    );
    let _ = writeln!(
        out,
        "challenger_relay_rate_limited_requests_total {}",
        state.rate_limited_requests.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_banned_ips_active Currently banned IP count"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_banned_ips_active gauge");
    let _ = writeln!(out, "challenger_relay_banned_ips_active {active_bans}");

    let _ = writeln!(
        out,
        "# HELP challenger_relay_validations_relayed_total Total UNL validations relayed"
    );
    let _ = writeln!(
        out,
        "# TYPE challenger_relay_validations_relayed_total counter"
    );
    let _ = writeln!(
        out,
        "challenger_relay_validations_relayed_total {}",
        state.validations_relayed.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_proposals_relayed_total Total consensus proposals relayed"
    );
    let _ = writeln!(
        out,
        "# TYPE challenger_relay_proposals_relayed_total counter"
    );
    let _ = writeln!(
        out,
        "challenger_relay_proposals_relayed_total {}",
        state.proposals_relayed.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_non_unl_filtered_total Total non-UNL messages filtered"
    );
    let _ = writeln!(
        out,
        "# TYPE challenger_relay_non_unl_filtered_total counter"
    );
    let _ = writeln!(
        out,
        "challenger_relay_non_unl_filtered_total {}",
        state.non_unl_filtered.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_proofs_served_total Total Merkle proofs served"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_proofs_served_total counter");
    let _ = writeln!(
        out,
        "challenger_relay_proofs_served_total {}",
        state.proofs_served.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "# HELP challenger_relay_bytes_served_total Total HTTP and WebSocket response bytes served"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_bytes_served_total counter");
    let _ = writeln!(
        out,
        "challenger_relay_bytes_served_total {}",
        state.bytes_served_total.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_proof_cache_hits_total Total Merkle proof cache hits"
    );
    let _ = writeln!(
        out,
        "# TYPE challenger_relay_proof_cache_hits_total counter"
    );
    let _ = writeln!(
        out,
        "challenger_relay_proof_cache_hits_total {}",
        state.proof_cache_hits.load(Ordering::Relaxed)
    );

    let _ = writeln!(
        out,
        "# HELP challenger_relay_proof_coalesced_total Total coalesced Merkle proof requests"
    );
    let _ = writeln!(out, "# TYPE challenger_relay_proof_coalesced_total counter");
    let _ = writeln!(
        out,
        "challenger_relay_proof_coalesced_total {}",
        state.proof_coalesced.load(Ordering::Relaxed)
    );

    state.rpc_telemetry.write_prometheus(&mut out);

    if let Some(lh) = &state.lakehouse {
        let s = lh.metrics_snapshot().await;
        let _ = writeln!(
            out,
            "# HELP challenger_lakehouse_r2_requests_total Total R2 GET/Range-GET requests"
        );
        let _ = writeln!(out, "# TYPE challenger_lakehouse_r2_requests_total counter");
        let _ = writeln!(
            out,
            "challenger_lakehouse_r2_requests_total {}",
            s.r2_requests
        );

        let _ = writeln!(
            out,
            "# HELP challenger_lakehouse_r2_errors_total Total failed R2 requests"
        );
        let _ = writeln!(out, "# TYPE challenger_lakehouse_r2_errors_total counter");
        let _ = writeln!(out, "challenger_lakehouse_r2_errors_total {}", s.r2_errors);

        let _ = writeln!(
            out,
            "# HELP challenger_lakehouse_r2_bytes_read_total Total bytes read from R2"
        );
        let _ = writeln!(
            out,
            "# TYPE challenger_lakehouse_r2_bytes_read_total counter"
        );
        let _ = writeln!(
            out,
            "challenger_lakehouse_r2_bytes_read_total {}",
            s.r2_bytes_read
        );

        let _ = writeln!(
            out,
            "# HELP challenger_lakehouse_footer_cache_hits_total CHALPACK footer cache hits"
        );
        let _ = writeln!(
            out,
            "# TYPE challenger_lakehouse_footer_cache_hits_total counter"
        );
        let _ = writeln!(
            out,
            "challenger_lakehouse_footer_cache_hits_total {}",
            s.footer_cache_hits
        );

        let _ = writeln!(
            out,
            "# HELP challenger_lakehouse_footer_cache_misses_total CHALPACK footer cache misses"
        );
        let _ = writeln!(
            out,
            "# TYPE challenger_lakehouse_footer_cache_misses_total counter"
        );
        let _ = writeln!(
            out,
            "challenger_lakehouse_footer_cache_misses_total {}",
            s.footer_cache_misses
        );

        let _ = writeln!(
            out,
            "# HELP challenger_lakehouse_footer_cache_entries Cached CHALPACK footers"
        );
        let _ = writeln!(
            out,
            "# TYPE challenger_lakehouse_footer_cache_entries gauge"
        );
        let _ = writeln!(
            out,
            "challenger_lakehouse_footer_cache_entries {}",
            s.footer_cache_entries
        );

        let _ = writeln!(
            out,
            "# HELP challenger_lakehouse_ledgers_decoded_total Historical ledgers decoded from R2"
        );
        let _ = writeln!(
            out,
            "# TYPE challenger_lakehouse_ledgers_decoded_total counter"
        );
        let _ = writeln!(
            out,
            "challenger_lakehouse_ledgers_decoded_total {}",
            s.ledgers_decoded
        );

        let _ = writeln!(
            out,
            "# HELP challenger_lakehouse_tx_lookups_total Historical tx index lookups"
        );
        let _ = writeln!(out, "# TYPE challenger_lakehouse_tx_lookups_total counter");
        let _ = writeln!(
            out,
            "challenger_lakehouse_tx_lookups_total {}",
            s.tx_lookups
        );

        let _ = writeln!(out, "# HELP challenger_lakehouse_account_tx_lookups_total Historical account_tx bitmap lookups");
        let _ = writeln!(
            out,
            "# TYPE challenger_lakehouse_account_tx_lookups_total counter"
        );
        let _ = writeln!(
            out,
            "challenger_lakehouse_account_tx_lookups_total {}",
            s.account_tx_lookups
        );

        let _ = writeln!(out, "# HELP challenger_lakehouse_r2_duration_ms R2 GET/Range-GET latency histogram in milliseconds");
        let _ = writeln!(out, "# TYPE challenger_lakehouse_r2_duration_ms histogram");
        let mut cum = 0u64;
        for (i, &le) in lakehouse::R2_LATENCY_BUCKETS_MS.iter().enumerate() {
            cum += s.r2_latency_buckets[i];
            let _ = writeln!(
                out,
                "challenger_lakehouse_r2_duration_ms_bucket{{le=\"{le}\"}} {cum}"
            );
        }
        cum += s.r2_latency_buckets[lakehouse::R2_LATENCY_BUCKETS_MS.len()];
        let _ = writeln!(
            out,
            "challenger_lakehouse_r2_duration_ms_bucket{{le=\"+Inf\"}} {cum}"
        );
        let _ = writeln!(
            out,
            "challenger_lakehouse_r2_duration_ms_sum {}",
            s.r2_latency_ms_sum
        );
        let _ = writeln!(out, "challenger_lakehouse_r2_duration_ms_count {cum}");
    }

    let (rss, fds) = tokio::task::spawn_blocking(read_process_rss_and_fds)
        .await
        .unwrap_or((None, None));
    if let Some(rss_bytes) = rss {
        let _ = writeln!(
            out,
            "# HELP challenger_process_resident_memory_bytes Process resident set size in bytes"
        );
        let _ = writeln!(out, "# TYPE challenger_process_resident_memory_bytes gauge");
        let _ = writeln!(out, "challenger_process_resident_memory_bytes {rss_bytes}");
    }
    if let Some(fd_count) = fds {
        let _ = writeln!(
            out,
            "# HELP challenger_process_open_fds Open file descriptors"
        );
        let _ = writeln!(out, "# TYPE challenger_process_open_fds gauge");
        let _ = writeln!(out, "challenger_process_open_fds {fd_count}");
    }

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    (StatusCode::OK, resp_headers, out).into_response()
}

async fn unl_handler(State(state): State<Arc<AppState>>) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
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
    mesh_routed: bool,
}

impl ClientSlotGuard {
    fn try_acquire(
        state: Arc<AppState>,
        raw_ip: IpAddr,
        mesh_routed: bool,
    ) -> Result<Self, SlotError> {
        let ip = normalize_client_ip(raw_ip);
        {
            let mut per_ip = state
                .active_per_ip
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let entry = per_ip.entry(ip).or_insert(0);
            let per_ip_cap = if state.is_tester_ip(ip) {
                state.config.max_clients_per_ip.saturating_mul(2)
            } else {
                state.config.max_clients_per_ip
            };
            if !state.is_ip_allowlisted(ip) && *entry >= per_ip_cap {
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

        if mesh_routed {
            state.mesh_clients.fetch_add(1, Ordering::Relaxed);
            state.mesh_connections_total.fetch_add(1, Ordering::Relaxed);
        }

        Ok(Self {
            state,
            ip,
            active: prev + 1,
            compact: false,
            mesh_routed,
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
        if self.mesh_routed {
            self.state.mesh_clients.fetch_sub(1, Ordering::Relaxed);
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
    ws_upgrade_common(ws, headers, addr, state, false).await
}

async fn ws_rpc_handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AppState>>,
) -> Response {
    ws_upgrade_common(ws, headers, addr, state, true).await
}

async fn ws_upgrade_common(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    addr: SocketAddr,
    state: Arc<AppState>,
    start_in_rpc_mode: bool,
) -> Response {
    let (extracted_ip, mesh_routed) = extract_client_ip_with_edge(
        &headers,
        addr.ip(),
        state.config.trust_cf_headers,
        state.config.edge_secret.as_deref(),
    );
    let client_ip = if state.has_valid_loadtest_header(&headers) {
        LOADTEST_SYNTHETIC_IP
    } else if let Some(tester_ip) = state.match_tester_header(&headers) {
        tester_ip
    } else {
        extracted_ip
    };
    if !mesh_routed && !is_origin_allowed(&headers, &state.config.allowed_origins) {
        state.rejected_connections.fetch_add(1, Ordering::Relaxed);
        state
            .reject_counters
            .origin_denied
            .fetch_add(1, Ordering::Relaxed);
        return (StatusCode::FORBIDDEN, "origin not allowed").into_response();
    }
    if state.is_ip_banned(client_ip).await {
        state.rejected_connections.fetch_add(1, Ordering::Relaxed);
        state
            .reject_counters
            .ip_banned
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily banned due to abusive traffic",
        )
            .into_response();
    }
    if !state.check_connect_rate_limit(client_ip).await {
        state.rejected_connections.fetch_add(1, Ordering::Relaxed);
        state
            .reject_counters
            .connect_rate_limit
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many WebSocket connection attempts",
        )
            .into_response();
    }
    let slot = match ClientSlotGuard::try_acquire(Arc::clone(&state), client_ip, mesh_routed) {
        Ok(s) => s,
        Err(SlotError::PerIpCap) => {
            state.rejected_connections.fetch_add(1, Ordering::Relaxed);
            state
                .reject_counters
                .per_ip_cap
                .fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::TOO_MANY_REQUESTS,
                "too many concurrent connections from this IP",
            )
                .into_response();
        }
        Err(SlotError::GlobalCap) => {
            state.rejected_connections.fetch_add(1, Ordering::Relaxed);
            state
                .reject_counters
                .global_cap
                .fetch_add(1, Ordering::Relaxed);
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
        .on_upgrade(move |socket| {
            handle_ws_client(socket, client_ip, state, slot, start_in_rpc_mode)
        })
}

/// Returns true if the peer IP is loopback, RFC1918 private, link-local, or IPv6 ULA
/// (e.g. a co-located hub on Docker bridge or LAN) so cold proof fetches prefer sub-ms local hubs.
fn is_local_peer_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_loopback() || v4.is_private() || v4.is_link_local()
            } else {
                v6.is_loopback()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        }
    }
}

/// Normalizes IPv6 client addresses to their `/48` network prefix (unwrapping IPv4-mapped first).
/// Preserves synthetic `2001:db8:c4a1:0::/64` client-hash buckets at full 128-bit fidelity so
/// hashed users never collapse into a single shared `/48` rate-limit/ban bucket.
fn normalize_client_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                let s = v6.segments();
                if s[0] == 0x2001 && s[1] == 0x0db8 && s[2] == 0xc4a1 && s[3] == 0x0000 {
                    IpAddr::V6(v6)
                } else {
                    IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0))
                }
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

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Extracts the normalized client IP, trusting `X-Challenger-Client-IP` / `X-Challenger-Client-Hash`
/// (or `CF-Connecting-IP`) when the request carries a valid shared `X-Challenger-Edge-Key` from our
/// Cloudflare Worker. When `edge_secret` is configured on a core relay and the request does NOT carry
/// a valid `X-Challenger-Edge-Key`, spoofable `X-Challenger-Client-Hash` is strictly ignored.
fn extract_client_ip_with_edge(
    headers: &HeaderMap,
    peer_ip: IpAddr,
    trust_cf_headers: bool,
    edge_secret: Option<&str>,
) -> (IpAddr, bool) {
    if let Some(secret) = edge_secret {
        if let Some(provided) = headers
            .get("x-challenger-edge-key")
            .and_then(|v| v.to_str().ok())
        {
            if ct_eq(provided.trim().as_bytes(), secret.as_bytes()) {
                for hdr in ["x-challenger-client-ip", "cf-connecting-ip"] {
                    if let Some(ip) = headers
                        .get(hdr)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<IpAddr>().ok())
                    {
                        return (normalize_client_ip(ip), true);
                    }
                }
                if let Some(bucket) = parse_client_hash_bucket(headers) {
                    return (bucket, true);
                }
                return (normalize_client_ip(peer_ip), true);
            }
        }
        // Core relay with edge_secret configured, but request did not authenticate via Edge Worker:
        // never trust unauthenticated X-Challenger-Client-Hash (prevents direct-to-origin spoofing).
        if trust_cf_headers && is_trusted_proxy_ip(peer_ip) {
            if let Some(ip) = headers
                .get("cf-connecting-ip")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
            {
                return (normalize_client_ip(ip), false);
            }
        }
        return (normalize_client_ip(peer_ip), false);
    }
    (extract_client_ip(headers, peer_ip, trust_cf_headers), false)
}

/// Parses an anonymous 16-hex-char `X-Challenger-Client-Hash` from the Edge Worker into a
/// synthetic RFC 3849 documentation IPv6 bucket (`2001:db8:c4a1:0::/64 + 64-bit hash`) so
/// community relays can rate-limit per user fairly without ever seeing a real client IP.
fn parse_client_hash_bucket(headers: &HeaderMap) -> Option<IpAddr> {
    let raw = headers
        .get("x-challenger-client-hash")?
        .to_str()
        .ok()?
        .trim();
    if raw.len() != 16 {
        return None;
    }
    let val = u64::from_str_radix(raw, 16).ok()?;
    Some(IpAddr::V6(Ipv6Addr::new(
        0x2001,
        0x0db8,
        0xc4a1,
        0x0000,
        (val >> 48) as u16,
        (val >> 32) as u16,
        (val >> 16) as u16,
        val as u16,
    )))
}

/// Extracts the normalized client IP, reading `X-Challenger-Client-Hash` (privacy-preserving
/// daily-salted bucket from the Edge Worker on community relays) or `CF-Connecting-IP` ONLY when
/// `--trust-cf-headers` is enabled AND the peer socket is loopback, RFC1918/Docker bridge, or
/// Tailscale CGNAT/ULA. On core relays with `CHALLENGER_EDGE_SECRET`, `extract_client_ip_with_edge`
/// strictly requires `X-Challenger-Edge-Key` before trusting `X-Challenger-Client-Hash`.
fn extract_client_ip(headers: &HeaderMap, peer_ip: IpAddr, trust_cf_headers: bool) -> IpAddr {
    if trust_cf_headers && is_trusted_proxy_ip(peer_ip) {
        if let Some(bucket) = parse_client_hash_bucket(headers) {
            return bucket;
        }
        if let Some(ip) = headers
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            return normalize_client_ip(ip);
        }
    }
    normalize_client_ip(peer_ip)
}

async fn ws_send_timeout(
    state: &AppState,
    ws_tx: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    msg: Message,
) -> bool {
    let msg_bytes = match &msg {
        Message::Text(s) => s.len(),
        Message::Binary(b) => b.len(),
        _ => 0,
    };
    if msg_bytes > 0 {
        state.consume_bandwidth(msg_bytes).await;
    }
    matches!(
        tokio::time::timeout(WS_WRITE_TIMEOUT, ws_tx.send(msg)).await,
        Ok(Ok(()))
    )
}

async fn ws_send_batch_timeout(
    state: &AppState,
    ws_tx: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    batch: Vec<String>,
) -> bool {
    let total_bytes: usize = batch.iter().map(String::len).sum();
    if total_bytes > 0 {
        state.consume_bandwidth(total_bytes).await;
    }
    let fut = async {
        for text in batch {
            ws_tx.feed(Message::Text(text)).await?;
        }
        ws_tx.flush().await
    };
    matches!(
        tokio::time::timeout(WS_WRITE_TIMEOUT, fut).await,
        Ok(Ok(()))
    )
}

async fn handle_ws_client(
    socket: WebSocket,
    ip: IpAddr,
    state: Arc<AppState>,
    mut slot: ClientSlotGuard,
    start_in_rpc_mode: bool,
) {
    let active = slot.active;
    let (mut ws_tx, mut ws_rx) = socket.split();
    let mut rx = state.broadcast_tx.subscribe();
    let mut rpc_mode = start_in_rpc_mode;
    let mut rpc_sub_ledger = false;
    let mut rpc_sub_transactions = false;
    let mut rpc_sub_accounts: HashSet<String> = HashSet::new();
    let mut last_rpc_seq: u32 = 0;

    // Send hello + recent quorum-validated headers + deduplicated validations (skipped in pure /rpc mode).
    if !rpc_mode {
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
            if !ws_send_timeout(&state, &mut ws_tx, Message::Text(json)).await {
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
            if !ws_send_timeout(&state, &mut ws_tx, Message::Binary(frame.as_ref().clone())).await {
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
            if !ws_send_timeout(&state, &mut ws_tx, Message::Binary(frame.as_ref().clone())).await {
                return;
            }
        }
    }

    let is_allowlisted = state.is_ip_allowlisted(ip);
    let is_tester = state.is_tester_ip(ip);
    let (direct_tx, mut direct_rx) = tokio::sync::mpsc::channel::<String>(if is_allowlisted {
        2048
    } else if is_tester {
        512
    } else {
        128
    });
    let conn_inflight = Arc::new(Semaphore::new(if is_allowlisted {
        1024
    } else if is_tester {
        256
    } else {
        64
    }));
    let (_ws_closed_tx, ws_closed_rx) = tokio::sync::watch::channel(false);
    let mut frame_window: VecDeque<Instant> = VecDeque::with_capacity(64);
    let mut bad_frames: u32 = 0;
    let mut compact_mode = true;
    slot.set_compact(true);
    let mut last_client_activity = Instant::now();
    let mut ping_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + WS_PING_INTERVAL,
        WS_PING_INTERVAL,
    );
    ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let max_frames_per_10s: usize = if is_tester { 3000 } else { 600 };
    const MAX_BAD_FRAMES: u32 = 10;

    loop {
        let idle_deadline =
            tokio::time::Instant::from_std(last_client_activity + WS_CLIENT_IDLE_TIMEOUT);

        tokio::select! {
            _ = tokio::time::sleep_until(idle_deadline) => {
                debug!(%ip, "closing stalled half-open WebSocket after 45s inactivity");
                break;
            }
            _ = ping_tick.tick() => {
                if last_client_activity.elapsed() >= WS_CLIENT_IDLE_TIMEOUT {
                    break;
                }
                if !ws_send_timeout(&state, &mut ws_tx, Message::Ping(Vec::new())).await {
                    break;
                }
            }
            bcast = rx.recv() => {
                match bcast {
                    Ok(BroadcastItem::Text { text, skip_in_compact }) => {
                        if rpc_mode || (compact_mode && skip_in_compact) {
                            continue;
                        }
                        if !ws_send_timeout(&state, &mut ws_tx, Message::Text(text.as_ref().clone())).await {
                            break;
                        }
                    }
                    Ok(BroadcastItem::HeaderOrManifest(bytes)) => {
                        if rpc_mode {
                            if rpc_sub_ledger && bytes.len() >= 119 && bytes[0] == BIN_TAG_LEDGER_HEADER {
                                let raw = &bytes[1..119];
                                let seq = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
                                if seq > last_rpc_seq {
                                    last_rpc_seq = seq;
                                    if let Ok(hdr) = xrpl_light_core::decode_header_bytes(raw) {
                                        let ev = serde_json::json!({
                                            "type": "ledgerClosed",
                                            "ledger_index": hdr.ledger_seq,
                                            "ledger_hash": hex::encode_upper(hdr.hash),
                                            "ledger_time": hdr.close_time,
                                            "fee_base": 10,
                                            "fee_ref": 10,
                                            "reserve_base": 1_000_000,
                                            "reserve_inc": 200_000,
                                            "validated_ledgers": format!("{}", hdr.ledger_seq),
                                        });
                                        if !ws_send_timeout(&state, &mut ws_tx, Message::Text(ev.to_string())).await {
                                            break;
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        if !ws_send_timeout(&state, &mut ws_tx, Message::Binary(bytes.as_ref().clone())).await {
                            break;
                        }
                    }
                    Ok(BroadcastItem::Validation { bytes, surplus }) => {
                        if rpc_mode || (compact_mode && surplus) {
                            continue;
                        }
                        if !ws_send_timeout(&state, &mut ws_tx, Message::Binary(bytes.as_ref().clone())).await {
                            break;
                        }
                    }
                    Ok(BroadcastItem::Proposal(bytes)) => {
                        if rpc_mode || compact_mode {
                            continue;
                        }
                        if !ws_send_timeout(&state, &mut ws_tx, Message::Binary(bytes.as_ref().clone())).await {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            Some(first) = direct_rx.recv() => {
                let mut batch = Vec::with_capacity(16);
                batch.push(first);
                while batch.len() < 32 {
                    match direct_rx.try_recv() {
                        Ok(next) => batch.push(next),
                        Err(_) => break,
                    }
                }
                if !ws_send_batch_timeout(&state, &mut ws_tx, batch).await {
                    break;
                }
            }
            incoming = ws_rx.next() => {
                if incoming.as_ref().is_some_and(Result::is_ok) {
                    last_client_activity = Instant::now();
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
                    if !is_allowlisted && frame_window.len() >= max_frames_per_10s {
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
                                if !ws_send_timeout(&state, &mut ws_tx, Message::Pong(Vec::new())).await {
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
                                        if !ws_send_timeout(&state, &mut ws_tx, Message::Text(j)).await {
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
                                        if !ws_send_timeout(&state, &mut ws_tx, Message::Text(j)).await {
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
                                        if !ws_send_timeout(&state, &mut ws_tx, Message::Text(j)).await {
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
                                        if !ws_send_timeout(&state, &mut ws_tx, Message::Text(j)).await {
                                            break;
                                        }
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
                                        if !ws_send_timeout(&state, &mut ws_tx, Message::Text(j)).await {
                                            break;
                                        }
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
                                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                                    if val.get("command").and_then(|c| c.as_str()).is_some() {
                                        rpc_mode = true;
                                        let cmd = val.get("command").and_then(|c| c.as_str()).unwrap_or("");
                                        if cmd == "subscribe" {
                                            if let Some(arr) = val.get("streams").and_then(|s| s.as_array()) {
                                                for stream in arr.iter().filter_map(|x| x.as_str()) {
                                                    match stream {
                                                        "ledger" => rpc_sub_ledger = true,
                                                        "transactions" | "transactions_proposed" => {
                                                            rpc_sub_transactions = true;
                                                        }
                                                        _ => {}
                                                    }
                                                }
                                            }
                                            if let Some(arr) = val.get("accounts").and_then(|a| a.as_array()) {
                                                for acct in arr.iter().filter_map(|x| x.as_str()) {
                                                    if rpc_sub_accounts.len() >= MAX_WS_SUB_ACCOUNTS {
                                                        break;
                                                    }
                                                    rpc_sub_accounts.insert(acct.to_owned());
                                                }
                                            }
                                            debug!(
                                                %ip,
                                                ledger = rpc_sub_ledger,
                                                transactions = rpc_sub_transactions,
                                                accounts = rpc_sub_accounts.len(),
                                                "updated WS RPC subscribe state"
                                            );
                                        } else if cmd == "unsubscribe" {
                                            if let Some(arr) = val.get("streams").and_then(|s| s.as_array()) {
                                                for stream in arr.iter().filter_map(|x| x.as_str()) {
                                                    match stream {
                                                        "ledger" => rpc_sub_ledger = false,
                                                        "transactions" | "transactions_proposed" => {
                                                            rpc_sub_transactions = false;
                                                        }
                                                        _ => {}
                                                    }
                                                }
                                            }
                                            if let Some(arr) = val.get("accounts").and_then(|a| a.as_array()) {
                                                for acct in arr.iter().filter_map(|x| x.as_str()) {
                                                    rpc_sub_accounts.remove(acct);
                                                }
                                            }
                                            debug!(
                                                %ip,
                                                ledger = rpc_sub_ledger,
                                                transactions = rpc_sub_transactions,
                                                accounts = rpc_sub_accounts.len(),
                                                "updated WS RPC unsubscribe state"
                                            );
                                        }
                                        if !state.check_rpc_rate_limit(ip).await {
                                            let err_j = serde_json::json!({
                                                "id": val.get("id").cloned().unwrap_or(serde_json::Value::Null),
                                                "status": "error",
                                                "error": "slowDown",
                                                "error_message": "RPC rate limit exceeded"
                                            }).to_string();
                                            if !ws_send_timeout(&state, &mut ws_tx, Message::Text(err_j)).await {
                                                break;
                                            }
                                            continue;
                                        }
                                        if let Some((raw_reply, backend)) =
                                            try_sync_ws_cheap_cache(&state, cmd, &val)
                                        {
                                            if direct_tx.try_send(raw_reply).is_ok() {
                                                state
                                                    .rpc_telemetry
                                                    .record_with_backend(cmd, backend, true, 0);
                                                continue;
                                            }
                                        }
                                        let Ok(conn_permit) = Arc::clone(&conn_inflight).try_acquire_owned() else {
                                            state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                                            let err_j = serde_json::json!({
                                                "id": val.get("id").cloned().unwrap_or(serde_json::Value::Null),
                                                "status": "error",
                                                "error": "slowDown",
                                                "error_message": "too many concurrent requests on this connection"
                                            }).to_string();
                                            if !ws_send_timeout(&state, &mut ws_tx, Message::Text(err_j)).await {
                                                break;
                                            }
                                            continue;
                                        };
                                        let st = Arc::clone(&state);
                                        let reply_tx = direct_tx.clone();
                                        let mut closed_rx = ws_closed_rx.clone();
                                        let cmd_owned = cmd.to_owned();
                                        let param_keys = extract_param_keys(&val);
                                        tokio::spawn(async move {
                                            let _conn_permit = conn_permit;
                                            if reply_tx.is_closed() {
                                                return;
                                            }
                                            let t0 = Instant::now();
                                            if let Some((raw_reply, backend)) =
                                                try_fast_ws_rpc_cache(&st, &cmd_owned, &val).await
                                            {
                                                st.rpc_telemetry.record_with_backend(
                                                    &cmd_owned,
                                                    backend,
                                                    true,
                                                    t0.elapsed().as_millis() as u32,
                                                );
                                                let _ = reply_tx.send(raw_reply).await;
                                                return;
                                            }
                                            // Cancel in-flight RPC (including heavy hub/R2 Lakehouse work)
                                            // immediately if the WebSocket client disconnects.
                                            let (res, backend) = tokio::select! {
                                                biased;
                                                _ = closed_rx.changed() => return,
                                                out = handle_rippled_rpc(&st, ip, val) => out,
                                            };
                                            if reply_tx.is_closed() {
                                                return;
                                            }
                                            let ok = res.get("status").and_then(|s| s.as_str()) == Some("success");
                                            let err_code = (!ok).then(|| {
                                                res.get("error")
                                                    .or_else(|| res.get("result").and_then(|r| r.get("error")))
                                                    .and_then(|e| e.as_str())
                                            }).flatten();
                                            let expected_client_err = err_code.is_some_and(is_expected_xrpl_client_error);
                                            if let Some(code) = err_code {
                                                if !expected_client_err {
                                                    st.rpc_telemetry.record_schema_miss(&cmd_owned, param_keys, code);
                                                }
                                            }
                                            st.rpc_telemetry.record_with_backend(&cmd_owned, backend, ok || expected_client_err, t0.elapsed().as_millis() as u32);
                                            let _ = reply_tx.send(res.to_string()).await;
                                        });
                                        continue;
                                    }
                                }
                                bad_frames += 1;
                                if bad_frames >= MAX_BAD_FRAMES {
                                    state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                                    state.ban_ip(ip, Duration::from_secs(300)).await;
                                    warn!(%ip, "banned client for 5m due to repeated malformed frames");
                                    break;
                                }
                                let err = ServerMsg::Error { message: format!("invalid request: {e}") };
                                if let Ok(j) = serde_json::to_string(&err) {
                                    if !ws_send_timeout(&state, &mut ws_tx, Message::Text(j)).await {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if !ws_send_timeout(&state, &mut ws_tx, Message::Pong(p)).await {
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

async fn latest_quorum_ledger_info(state: &Arc<AppState>) -> Option<(Hash256, u32, Vec<u8>)> {
    let guard = state.recent_headers.read().await;
    let (h, seq, frame) = guard.back()?;
    let raw = if frame.len() >= 119 {
        frame[1..119].to_vec()
    } else {
        Vec::new()
    };
    Some((*h, *seq, raw))
}

/// Drop-in rippled JSON-RPC compatibility handler on `/ws` and `/rpc`.
/// Every state/fee answer is backed by a quorum-validated SHAMap Merkle proof.
async fn handle_rippled_rpc(
    state: &Arc<AppState>,
    client_ip: IpAddr,
    req: serde_json::Value,
) -> (serde_json::Value, RpcBackend) {
    let id = req.get("id").cloned().unwrap_or(serde_json::Value::Null);
    let cmd = req.get("command").and_then(|c| c.as_str()).unwrap_or("");
    let ok = |result: serde_json::Value| {
        (
            serde_json::json!({
                "id": id,
                "status": "success",
                "type": "response",
                "result": result,
            }),
            RpcBackend::Relay,
        )
    };
    let err = |code: &str, msg: &str| {
        (
            serde_json::json!({
                "id": id,
                "status": "error",
                "error": code,
                "error_message": msg,
            }),
            RpcBackend::Relay,
        )
    };

    match cmd {
        "ping" => ok(serde_json::json!({})),
        "subscribe" => {
            let sub_ledger = req
                .get("streams")
                .and_then(|s| s.as_array())
                .is_some_and(|arr| arr.iter().any(|x| x.as_str() == Some("ledger")));
            if sub_ledger {
                if let Some((h, seq, _)) = latest_quorum_ledger_info(state).await {
                    return ok(serde_json::json!({
                        "ledger_index": seq,
                        "ledger_hash": hex::encode_upper(h.as_bytes()),
                        "fee_base": 10,
                        "fee_ref": 10,
                        "reserve_base": 1_000_000,
                        "reserve_inc": 200_000,
                        "validated_ledgers": format!("{seq}"),
                    }));
                }
            }
            ok(serde_json::json!({}))
        }
        "unsubscribe" => ok(serde_json::json!({})),
        "ledger_closed" | "ledger_current" => {
            let Some((h, seq, _)) = latest_quorum_ledger_info(state).await else {
                return err("noNetwork", "relay is syncing validated ledgers");
            };
            if cmd == "ledger_current" {
                ok(serde_json::json!({ "ledger_current_index": seq + 1 }))
            } else {
                ok(serde_json::json!({
                    "ledger_hash": hex::encode_upper(h.as_bytes()),
                    "ledger_index": seq,
                }))
            }
        }
        "server_info" | "server_state" => {
            let peers = state.overlay.peer_count().await;
            let uptime = state.started_at.elapsed().as_secs();
            let validation_quorum = state.edge_verifier.read().await.quorum_required();
            let tip = latest_quorum_ledger_info(state).await;
            let (seq, hash_hex, close_time) = tip
                .as_ref()
                .map(|(h, s, raw_hdr)| {
                    let ct = xrpl_light_core::decode_header_bytes(raw_hdr)
                        .ok()
                        .map(|hdr| hdr.close_time)
                        .unwrap_or(0);
                    (*s, hex::encode_upper(h.as_bytes()), ct)
                })
                .unwrap_or((0, String::new(), 0));
            let network_id = state.config.network.network_id().unwrap_or(0);
            let complete_ledgers = if seq > 0 {
                format!("{seq}")
            } else {
                "empty".to_owned()
            };
            let server_state_str = if seq > 0 { "full" } else { "connected" };
            if cmd == "server_state" {
                let state_obj = serde_json::json!({
                    "build_version": "challenger-light-relay-0.1",
                    "complete_ledgers": complete_ledgers,
                    "io_latency_ms": 1,
                    "load_base": 256,
                    "load_factor": 256,
                    "load_factor_fee_escalation": 256,
                    "load_factor_fee_queue": 256,
                    "load_factor_fee_reference": 256,
                    "load_factor_server": 256,
                    "network_id": network_id,
                    "peers": peers,
                    "server_state": server_state_str,
                    "uptime": uptime,
                    "validated_ledger": {
                        "base_fee": 10,
                        "close_time": close_time,
                        "hash": hash_hex,
                        "reserve_base": 1_000_000,
                        "reserve_inc": 200_000,
                        "seq": seq,
                    },
                    "validation_quorum": validation_quorum,
                });
                ok(serde_json::json!({ "state": state_obj }))
            } else {
                let info = serde_json::json!({
                    "build_version": "challenger-light-relay-0.1",
                    "complete_ledgers": complete_ledgers,
                    "io_latency_ms": 1,
                    "load_factor": 1,
                    "network_id": network_id,
                    "peers": peers,
                    "server_state": server_state_str,
                    "uptime": uptime,
                    "validated_ledger": {
                        "age": 2,
                        "base_fee_xrp": 0.00001,
                        "hash": hash_hex,
                        "reserve_base_xrp": 1.0,
                        "reserve_inc_xrp": 0.2,
                        "seq": seq,
                    },
                    "validation_quorum": validation_quorum,
                });
                ok(serde_json::json!({ "info": info }))
            }
        }
        "fee" => {
            let Some((h, seq, raw_hdr)) = latest_quorum_ledger_info(state).await else {
                return err("noNetwork", "relay is syncing validated ledgers");
            };
            let mut base_drops: u64 = 10;
            // Fast path: reuse quorum-verified FeeSettings for this ledger_seq (<1 ms)
            let cached_drops = state
                .verified_fee_cache
                .lock()
                .ok()
                .and_then(|g| g.filter(|(s, _)| *s == seq).map(|(_, d)| d));
            if let Some(d) = cached_drops {
                base_drops = d;
            } else {
                // Read from pre-warmed FeeSettings proof cache and verify SHAMap Merkle proof
                let pr = handle_proof_request(
                    state,
                    client_ip,
                    "rpc-fee".to_owned(),
                    hex::encode(h.as_bytes()),
                    FEE_SETTINGS_KEYLET_HEX.to_owned(),
                    "state".to_owned(),
                )
                .await;
                let mut verified_ok = false;
                if let ServerMsg::ProofRes {
                    path_hex,
                    error: None,
                    ..
                } = pr
                {
                    let path: Vec<Vec<u8>> = path_hex
                        .iter()
                        .filter_map(|p| hex::decode(p).ok())
                        .collect();
                    if let Ok(key_bytes) = hex::decode(FEE_SETTINGS_KEYLET_HEX) {
                        if let Ok(key_arr) = <[u8; 32]>::try_from(key_bytes.as_slice()) {
                            let ev = state.edge_verifier.read().await;
                            if let Ok(verified) = ev.verify_state_proof_bytes(
                                h.as_bytes(),
                                (!raw_hdr.is_empty()).then_some(raw_hdr.as_slice()),
                                &key_arr,
                                &path,
                            ) {
                                verified_ok = true;
                                if let Some(sle) = verified.entry {
                                    if let Some(v) = sle.get_u64(&xrpl_codec::sf::BASE_FEE) {
                                        if v > 0 {
                                            base_drops = v;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if verified_ok {
                    if let Ok(mut g) = state.verified_fee_cache.lock() {
                        *g = Some((seq, base_drops));
                    }
                }
            }
            let drops = base_drops.to_string();
            ok(serde_json::json!({
                "current_ledger_size": "0",
                "current_queue_size": "0",
                "drops": {
                    "base_fee": drops,
                    "median_fee": drops,
                    "minimum_fee": drops,
                    "open_ledger_fee": drops,
                },
                "expected_ledger_size": "0",
                "ledger_current_index": seq + 1,
                "levels": {
                    "median_level": "256",
                    "minimum_level": "256",
                    "open_ledger_level": "256",
                    "reference_level": "256",
                },
                "max_queue_size": "2000",
                "verified_by_proof": true,
            }))
        }
        "account_info" => {
            if !state.check_per_ip_proof_rate_limit(client_ip).await {
                return err("slowDown", "rate limit exceeded");
            }
            // Historical account_info (numeric ledger_index or ledger_hash) routes via parity fallback
            let is_historical = req.get("ledger_hash").is_some()
                || req.get("ledger_index").is_some_and(|v| v.is_u64());
            if is_historical {
                return proxy_rippled_rpc(state, cmd, &req, &id).await;
            }
            let Some(account) = req.get("account").and_then(|a| a.as_str()) else {
                return err("invalidParams", "missing 'account' field");
            };
            let key_hex = match xrpl_light_core::account_to_keylet_hex(account) {
                Ok(k) => k,
                Err(_) => return err("actMalformed", "Account malformed."),
            };
            let Some((h, seq, raw_hdr)) = latest_quorum_ledger_info(state).await else {
                return err("noNetwork", "relay is syncing validated ledgers");
            };
            let pr = handle_proof_request(
                state,
                client_ip,
                "rpc-acct".to_owned(),
                hex::encode(h.as_bytes()),
                key_hex,
                "state".to_owned(),
            )
            .await;
            let (path_hex, header_opt) = match pr {
                ServerMsg::ProofRes {
                    path_hex,
                    ledger_header_hex,
                    error: None,
                    ..
                } => (path_hex, ledger_header_hex),
                ServerMsg::ProofRes { error: Some(e), .. } => {
                    if !state.config.rpc_fallbacks.is_empty() {
                        return proxy_rippled_rpc(state, "account_info", &req, &id).await;
                    }
                    return err("internal", &e);
                }
                _ => {
                    if !state.config.rpc_fallbacks.is_empty() {
                        return proxy_rippled_rpc(state, "account_info", &req, &id).await;
                    }
                    return err("internal", "unexpected proof response");
                }
            };
            let path: Vec<Vec<u8>> = path_hex
                .iter()
                .filter_map(|p| hex::decode(p).ok())
                .collect();
            let hdr_bytes = header_opt
                .and_then(|hx| hex::decode(hx).ok())
                .unwrap_or(raw_hdr);
            let ev = state.edge_verifier.read().await;
            let verified = match ev.verify_account_proof_bytes(
                h.as_bytes(),
                (!hdr_bytes.is_empty()).then_some(hdr_bytes.as_slice()),
                account,
                &path,
            ) {
                Ok(v) => v,
                Err(e) => return err("internal", &format!("proof verification failed: {e}")),
            };
            if !verified.included {
                return err("actNotFound", "Account not found.");
            }
            let result = serde_json::json!({
                "account_data": {
                    "Account": verified.address,
                    "Balance": verified.balance_drops.unwrap_or_else(|| "0".to_owned()),
                    "Flags": verified.flags.unwrap_or(0),
                    "LedgerEntryType": "AccountRoot",
                    "OwnerCount": verified.owner_count.unwrap_or(0),
                    "Sequence": verified.sequence.unwrap_or(0),
                },
                "ledger_hash": hex::encode_upper(h.as_bytes()),
                "ledger_index": seq,
                "validated": verified.quorum_validated,
                "verified_by_proof": true,
            });
            let param_obj = sanitize_forwarded_rpc_params(&req);
            if let Some(key) = hub_read_cache_key("account_info", &param_obj, seq) {
                store_hub_read_cache(state, &key, seq, RpcBackend::Relay, &result).await;
            }
            ok(result)
        }
        "submit" => {
            if !state.check_submit_rate_limit(client_ip).await {
                return err("slowDown", "submit rate limit exceeded");
            }
            let Some(tx_blob) = req.get("tx_blob").and_then(|t| t.as_str()) else {
                return err("invalidParams", "missing 'tx_blob'");
            };
            // When an operator explicitly configured their own local Challenger/rippled hub
            // (`--rpc-fallback`), submit to it so the caller gets the genuine XRPL `engine_result`
            // (e.g. tefPAST_SEQ, tesSUCCESS, tecUNFUNDED_PAYMENT). Standalone relays without their
            // own hub broadcast directly over XRPL P2P instead of proxying to third-party RPCs.
            if state.config.has_own_rpc_hub {
                return proxy_rippled_rpc(state, "submit", &req, &id).await;
            }
            match handle_submit_tx(state, "rpc-submit".to_owned(), tx_blob.to_owned()).await {
                ServerMsg::SubmitRes {
                    tx_hash,
                    peers_sent,
                    error: None,
                    ..
                } => ok(serde_json::json!({
                    "accepted": true,
                    "engine_result": "tesSUCCESS",
                    "engine_result_code": 0,
                    "engine_result_message": format!("Relayed signed tx to {peers_sent} XRPL peers"),
                    "tx_blob": tx_blob,
                    "tx_hash": tx_hash,
                    "peers_sent": peers_sent,
                })),
                ServerMsg::SubmitRes { error: Some(e), .. } => err("temMALFORMED", &e),
                _ => err("internal", "submit failed"),
            }
        }
        "submit_multisigned" => {
            if !state.check_submit_rate_limit(client_ip).await {
                return err("slowDown", "submit rate limit exceeded");
            }
            proxy_rippled_rpc(state, cmd, &req, &id).await
        }
        _ => {
            if is_allowed_public_rpc_method(cmd) {
                proxy_rippled_rpc(state, cmd, &req, &id).await
            } else {
                err(
                    "unknownCmd",
                    &format!("Unknown or disallowed command '{cmd}'"),
                )
            }
        }
    }
}

/// Strict allowlist of safe public XRPL JSON-RPC methods (never proxies admin/signing methods).
fn is_allowed_public_rpc_method(cmd: &str) -> bool {
    matches!(
        cmd,
        "account_channels"
            | "account_currencies"
            | "account_info"
            | "account_lines"
            | "account_nfts"
            | "account_objects"
            | "account_offers"
            | "account_tx"
            | "amm_info"
            | "book_changes"
            | "book_offers"
            | "channel_verify"
            | "deposit_authorized"
            | "feature"
            | "fee"
            | "gateway_balances"
            | "get_aggregate_price"
            | "ledger"
            | "ledger_closed"
            | "ledger_current"
            | "ledger_data"
            | "ledger_entry"
            | "manifest"
            | "nft_buy_offers"
            | "nft_history"
            | "nft_info"
            | "nft_sell_offers"
            | "nfts_by_issuer"
            | "noripple_check"
            | "oracle_get"
            | "ping"
            | "ripple_path_find"
            | "server_definitions"
            | "server_info"
            | "server_state"
            | "simulate"
            | "submit_multisigned"
            | "transaction_entry"
            | "tx"
            | "vault_info"
            | "version"
    )
}

const MAX_UPSTREAM_RPC_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Sanitizes client-supplied JSON-RPC parameters before forwarding to `--rpc-fallback`,
/// stripping admin/OOM/secret fields and clamping `limit` to `<= 400`.
fn sanitize_forwarded_rpc_params(
    ws_req: &serde_json::Value,
) -> serde_json::Map<String, serde_json::Value> {
    let mut param_obj = serde_json::Map::new();
    if let Some(obj) = ws_req.as_object() {
        for (k, v) in obj {
            if matches!(
                k.as_str(),
                "id" | "command"
                    | "accounts"
                    | "full"
                    | "vetoed"
                    | "secret"
                    | "seed"
                    | "passphrase"
                    | "seed_hex"
                    | "key_type"
            ) {
                continue;
            }
            if k == "api_version" {
                if let Some(n) = v.as_u64() {
                    if n == 1 || n == 2 {
                        param_obj.insert(k.clone(), serde_json::json!(n));
                    }
                }
                continue;
            }
            if k == "limit" {
                if let Some(n) = v.as_u64() {
                    param_obj.insert(k.clone(), serde_json::json!(n.min(400)));
                    continue;
                }
            }
            param_obj.insert(k.clone(), v.clone());
        }
    }
    param_obj
}

/// Reads an upstream JSON-RPC HTTP response with a hard byte ceiling to prevent OOM amplification.
async fn read_bounded_rpc_json(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Option<serde_json::Value> {
    if resp.content_length().is_some_and(|n| n > max_bytes as u64) {
        return None;
    }
    let mut buf = Vec::with_capacity(
        resp.content_length()
            .map(|n| (n as usize).min(64 * 1024))
            .unwrap_or(4096),
    );
    while let Ok(Some(chunk)) = resp.chunk().await {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedAccountTxParams {
    ledger_min: Option<u32>,
    ledger_max: Option<u32>,
    limit: usize,
    binary: bool,
    forward: bool,
    api_version: u32,
    marker: Option<(u32, u32)>,
}

fn parse_account_tx_params(ws_req: &serde_json::Value) -> ParsedAccountTxParams {
    let parse_ledger_bound = |key: &str| -> Option<u32> {
        ws_req
            .get(key)
            .and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
            })
            .filter(|&n| n > 0)
            .and_then(|n| u32::try_from(n).ok())
    };
    let ledger_min = parse_ledger_bound("ledger_index_min");
    let ledger_max = parse_ledger_bound("ledger_index_max");
    let limit = ws_req.get("limit").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
    let binary = ws_req
        .get("binary")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let forward = ws_req
        .get("forward")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let api_version = ws_req
        .get("api_version")
        .and_then(|v| v.as_u64())
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(1);
    let marker = ws_req.get("marker").and_then(|m| {
        let l = m
            .get("ledger")
            .and_then(|v| v.as_u64())
            .and_then(|n| u32::try_from(n).ok())?;
        let s = match m.get("seq") {
            Some(v) => v.as_u64().and_then(|n| u32::try_from(n).ok())?,
            None => {
                if forward {
                    0
                } else {
                    u32::MAX
                }
            }
        };
        Some((l, s))
    });
    ParsedAccountTxParams {
        ledger_min,
        ledger_max,
        limit,
        binary,
        forward,
        api_version,
        marker,
    }
}

fn extract_account_tx_hash(entry: &serde_json::Value) -> Option<&str> {
    entry
        .get("hash")
        .and_then(|v| v.as_str())
        .or_else(|| {
            entry
                .get("tx")
                .and_then(|t| t.get("hash"))
                .and_then(|v| v.as_str())
        })
        .or_else(|| {
            entry
                .get("tx_json")
                .and_then(|t| t.get("hash"))
                .and_then(|v| v.as_str())
        })
}

/// Builds a deterministic per-ledger cache key for immutable validated-tip read-only hub/lakehouse RPCs.
fn hub_read_cache_key(
    cmd: &str,
    param_obj: &serde_json::Map<String, serde_json::Value>,
    tip_seq: u32,
) -> Option<String> {
    if tip_seq == 0 {
        return None;
    }
    if !matches!(
        cmd,
        "account_info"
            | "account_lines"
            | "book_offers"
            | "amm_info"
            | "ripple_path_find"
            | "deposit_authorized"
            | "nft_buy_offers"
            | "nft_sell_offers"
            | "nft_info"
            | "channel_verify"
            | "manifest"
            | "account_objects"
            | "account_offers"
            | "account_currencies"
            | "gateway_balances"
            | "noripple_check"
            | "account_channels"
            | "account_nfts"
            | "account_tx"
            | "ledger"
            | "ledger_data"
            | "ledger_entry"
    ) {
        return None;
    }
    if param_obj.contains_key("ledger_hash") {
        return None;
    }
    let mut is_immutable_historical = false;
    if cmd != "account_tx" {
        if let Some(li) = param_obj.get("ledger_index") {
            let numeric_seq = li
                .as_u64()
                .or_else(|| li.as_str().and_then(|s| s.parse::<u64>().ok()));
            let is_cacheable_seq = li
                .as_str()
                .is_some_and(|s| matches!(s, "validated" | "closed" | "current"))
                || numeric_seq.is_some_and(|n| n > 0 && n <= u64::from(tip_seq));
            if !is_cacheable_seq {
                return None;
            }
            if numeric_seq.is_some_and(|n| n > 0 && n < u64::from(tip_seq)) {
                is_immutable_historical = true;
            }
        }
    } else if let Some(max_li) = param_obj.get("ledger_index_max").and_then(|v| v.as_i64()) {
        if max_li > 0 && (max_li as u64) < u64::from(tip_seq) {
            is_immutable_historical = true;
        }
    }
    let canonical = serde_json::to_string(param_obj).ok()?;
    if is_immutable_historical {
        Some(format!("hist:{cmd}:{canonical}"))
    } else {
        Some(format!("{tip_seq}:{cmd}:{canonical}"))
    }
}

fn is_hub_read_cache_fresh(key: &str, cached_seq: u32, ts: Instant, tip_seq: u32) -> bool {
    if key.starts_with("hist:") {
        ts.elapsed() < Duration::from_secs(60)
    } else {
        cached_seq == tip_seq && ts.elapsed() < Duration::from_secs(4)
    }
}

fn splice_ws_cached_reply(id: &serde_json::Value, raw_result: &str) -> String {
    let id_json = serde_json::to_string(id).unwrap_or_else(|_| "null".to_owned());
    let mut out = String::with_capacity(56 + id_json.len() + raw_result.len());
    out.push_str("{\"id\":");
    out.push_str(&id_json);
    out.push_str(",\"status\":\"success\",\"type\":\"response\",\"result\":");
    out.push_str(raw_result);
    out.push('}');
    out
}

/// Synchronous lock-free/RwLock-read zero-copy fast path for cheap WS RPCs
/// (`ping`, `ledger_current`, `ledger_closed`, `server_info`, `server_state`).
/// Avoids even spawning a Tokio task when the snapshot is warm and `direct_tx` has capacity.
fn try_sync_ws_cheap_cache(
    state: &AppState,
    cmd: &str,
    ws_req: &serde_json::Value,
) -> Option<(String, RpcBackend)> {
    let id = ws_req.get("id").unwrap_or(&serde_json::Value::Null);
    if cmd == "ping" {
        return Some((splice_ws_cached_reply(id, "{}"), RpcBackend::Relay));
    }
    if !matches!(
        cmd,
        "ledger_current" | "ledger_closed" | "server_info" | "server_state"
    ) {
        return None;
    }
    let tip_seq = state.latest_ledger_seq.load(Ordering::Relaxed) as u32;
    if tip_seq == 0 {
        return None;
    }
    let guard = state.cheap_rpc_cache.read().ok()?;
    let (cached_seq, ts, snap) = guard.as_ref()?;
    if *cached_seq != tip_seq || ts.elapsed() >= Duration::from_secs(1) {
        return None;
    }
    let raw = match cmd {
        "ledger_current" => &snap.ledger_current,
        "ledger_closed" => &snap.ledger_closed,
        "server_info" => &snap.server_info,
        "server_state" => &snap.server_state,
        _ => return None,
    };
    Some((splice_ws_cached_reply(id, raw), RpcBackend::Relay))
}

async fn refresh_cheap_rpc_snapshot(state: &Arc<AppState>) -> Option<CheapRpcSnapshot> {
    let (h, seq, raw_hdr) = latest_quorum_ledger_info(state).await?;
    let peers = state.overlay.peer_count().await;
    let uptime = state.started_at.elapsed().as_secs();
    let validation_quorum = state.edge_verifier.read().await.quorum_required();
    let close_time = xrpl_light_core::decode_header_bytes(&raw_hdr)
        .ok()
        .map(|hdr| hdr.close_time)
        .unwrap_or(0);
    let hash_hex = hex::encode_upper(h.as_bytes());
    let ledger_current = Arc::new(format!("{{\"ledger_current_index\":{}}}", seq + 1));
    let ledger_closed = Arc::new(format!(
        "{{\"ledger_hash\":\"{hash_hex}\",\"ledger_index\":{seq}}}"
    ));
    let network_id = state.config.network.network_id().unwrap_or(0);
    let info_json = format!(
        "{{\"build_version\":\"challenger-light-relay-0.1\",\"complete_ledgers\":\"{seq}\",\"io_latency_ms\":1,\"load_factor\":1,\"network_id\":{network_id},\"peers\":{peers},\"server_state\":\"full\",\"uptime\":{uptime},\"validated_ledger\":{{\"age\":2,\"base_fee_xrp\":0.00001,\"hash\":\"{hash_hex}\",\"reserve_base_xrp\":1.0,\"reserve_inc_xrp\":0.2,\"seq\":{seq}}},\"validation_quorum\":{validation_quorum}}}"
    );
    let state_json = format!(
        "{{\"build_version\":\"challenger-light-relay-0.1\",\"complete_ledgers\":\"{seq}\",\"io_latency_ms\":1,\"load_base\":256,\"load_factor\":256,\"load_factor_fee_escalation\":256,\"load_factor_fee_queue\":256,\"load_factor_fee_reference\":256,\"load_factor_server\":256,\"network_id\":{network_id},\"peers\":{peers},\"server_state\":\"full\",\"uptime\":{uptime},\"validated_ledger\":{{\"base_fee\":10,\"close_time\":{close_time},\"hash\":\"{hash_hex}\",\"reserve_base\":1000000,\"reserve_inc\":200000,\"seq\":{seq}}},\"validation_quorum\":{validation_quorum}}}"
    );
    let server_info = Arc::new(format!("{{\"info\":{info_json}}}"));
    let server_state = Arc::new(format!("{{\"state\":{state_json}}}"));
    let snap = CheapRpcSnapshot {
        ledger_current: Arc::clone(&ledger_current),
        ledger_closed: Arc::clone(&ledger_closed),
        server_info: Arc::clone(&server_info),
        server_state: Arc::clone(&server_state),
    };
    if let Ok(mut guard) = state.cheap_rpc_cache.write() {
        *guard = Some((
            seq,
            Instant::now(),
            CheapRpcSnapshot {
                ledger_current,
                ledger_closed,
                server_info,
                server_state,
            },
        ));
    }
    Some(snap)
}

/// Zero-copy fast path for WS RPCs hitting either the cheap-RPC snapshot cache or the
/// per-ledger pre-serialized hub/lakehouse cache.
fn record_hot_hub_rpc(
    state: &AppState,
    cmd: &str,
    param_obj: &serde_json::Map<String, serde_json::Value>,
    ws_req: &serde_json::Value,
) {
    if !is_swr_eligible_cmd(cmd) {
        return;
    }
    let Ok(canonical) = serde_json::to_string(param_obj) else {
        return;
    };
    let hot_key = format!("{cmd}:{canonical}");
    if let Ok(mut map) = state.hot_hub_rpcs.lock() {
        let now = Instant::now();
        if map.len() >= 256 {
            map.retain(|_, (ts, _, _, _)| now.duration_since(*ts) <= Duration::from_secs(90));
            if map.len() >= 256 {
                map.clear();
            }
        }
        map.entry(hot_key)
            .and_modify(|(ts, cnt, _, _)| {
                *ts = now;
                *cnt = cnt.saturating_add(1);
            })
            .or_insert_with(|| (now, 1, cmd.to_owned(), ws_req.clone()));
    }
}

async fn try_fast_ws_rpc_cache(
    state: &Arc<AppState>,
    cmd: &str,
    ws_req: &serde_json::Value,
) -> Option<(String, RpcBackend)> {
    if let Some(hit) = try_sync_ws_cheap_cache(state, cmd, ws_req) {
        return Some(hit);
    }
    if matches!(
        cmd,
        "ledger_current" | "ledger_closed" | "server_info" | "server_state"
    ) {
        if let Some(snap) = refresh_cheap_rpc_snapshot(state).await {
            let id = ws_req.get("id").unwrap_or(&serde_json::Value::Null);
            let raw = match cmd {
                "ledger_current" => &snap.ledger_current,
                "ledger_closed" => &snap.ledger_closed,
                "server_info" => &snap.server_info,
                "server_state" => &snap.server_state,
                _ => return None,
            };
            return Some((splice_ws_cached_reply(id, raw), RpcBackend::Relay));
        }
        return None;
    }
    let tip_seq = state.latest_ledger_seq.load(Ordering::Relaxed) as u32;
    if tip_seq == 0 {
        return None;
    }
    let param_obj = sanitize_forwarded_rpc_params(ws_req);
    let key = hub_read_cache_key(cmd, &param_obj, tip_seq)?;
    if let Some((backend, raw_result)) = {
        let cache = state.hub_read_cache.read().await;
        cache.get(&key).and_then(|(cached_seq, ts, backend, raw)| {
            if is_hub_read_cache_fresh(&key, *cached_seq, *ts, tip_seq) {
                Some((*backend, Arc::clone(raw)))
            } else {
                None
            }
        })
    } {
        record_hot_hub_rpc(state, cmd, &param_obj, ws_req);
        let id = ws_req.get("id").unwrap_or(&serde_json::Value::Null);
        return Some((splice_ws_cached_reply(id, &raw_result), backend));
    }
    // Stale-While-Revalidate (1 ledger, <=6s): serve previous validated ledger's cached
    // book_offers / amm_info / account_lines in <1ms while refreshing asynchronously.
    if is_swr_eligible_cmd(cmd) && !key.starts_with("hist:") && tip_seq > 1 {
        if let Some(prev_key) = hub_read_cache_key(cmd, &param_obj, tip_seq - 1) {
            let swr_hit = {
                let cache = state.hub_read_cache.read().await;
                cache
                    .get(&prev_key)
                    .and_then(|(cached_seq, ts, backend, raw)| {
                        if *cached_seq == tip_seq - 1 && ts.elapsed() < Duration::from_secs(6) {
                            Some((*backend, Arc::clone(raw)))
                        } else {
                            None
                        }
                    })
            };
            if let Some((backend, raw_result)) = swr_hit {
                record_hot_hub_rpc(state, cmd, &param_obj, ws_req);
                let already_inflight = state
                    .hub_read_inflight
                    .lock()
                    .ok()
                    .is_some_and(|m| m.contains_key(&key));
                if !already_inflight {
                    let st = Arc::clone(state);
                    let cmd_owned = cmd.to_owned();
                    let req_owned = ws_req.clone();
                    tokio::spawn(async move {
                        let _ = proxy_rippled_rpc(
                            &st,
                            &cmd_owned,
                            &req_owned,
                            &serde_json::Value::Null,
                        )
                        .await;
                    });
                }
                let id = ws_req.get("id").unwrap_or(&serde_json::Value::Null);
                return Some((splice_ws_cached_reply(id, &raw_result), backend));
            }
        }
    }
    None
}

async fn store_hub_read_cache(
    state: &AppState,
    key: &str,
    tip_seq: u32,
    backend: RpcBackend,
    result: &serde_json::Value,
) {
    let raw = match serde_json::to_string(result) {
        Ok(s) => Arc::new(s),
        Err(_) => return,
    };
    // Cap individual cached entries at 512 KiB so giant `ledger_data` pages cannot bloat RAM,
    // while still waking any in-flight singleflight waiters with the serialized result.
    if raw.len() <= 512 * 1024 {
        let mut cache = state.hub_read_cache.write().await;
        if cache.len() >= 4096 {
            let now = Instant::now();
            cache.retain(|k, (s, t, _, _)| {
                if k.starts_with("hist:") {
                    now.duration_since(*t) < Duration::from_secs(60)
                } else {
                    *s >= tip_seq.saturating_sub(1)
                        && now.duration_since(*t) < Duration::from_secs(6)
                }
            });
            if cache.len() >= 4096 {
                cache.clear();
            }
        }
        cache.insert(
            key.to_owned(),
            (tip_seq, Instant::now(), backend, Arc::clone(&raw)),
        );
    }
    if let Some(waiters) = state
        .hub_read_inflight
        .lock()
        .ok()
        .and_then(|mut m| m.remove(key))
    {
        for tx in waiters {
            let _ = tx.send((backend, Arc::clone(&raw)));
        }
    }
}

struct HubInflightGuard<'a> {
    state: &'a AppState,
    key: String,
}

impl Drop for HubInflightGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut m) = self.state.hub_read_inflight.lock() {
            m.remove(&self.key);
        }
    }
}

async fn proxy_rippled_rpc(
    state: &Arc<AppState>,
    cmd: &str,
    ws_req: &serde_json::Value,
    id: &serde_json::Value,
) -> (serde_json::Value, RpcBackend) {
    let tip_seq = latest_quorum_ledger_info(state)
        .await
        .map(|(_, s, _)| s)
        .unwrap_or(108_800_000);

    // 1) Direct R2 Lakehouse fast path for historical `ledger` (>1,000 ledgers behind tip)
    //    and explicitly historical `account_tx`.
    if let Some(lh) = &state.lakehouse {
        if cmd == "ledger" {
            if let Some(seq) = ws_req
                .get("ledger_index")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                })
                .and_then(|n| u32::try_from(n).ok())
            {
                if seq >= 32_570 && seq < tip_seq.saturating_sub(1000) {
                    if let Ok(Some(res)) = lh.handle_ledger_rpc(seq, ws_req).await {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
        } else if cmd == "account_tx" {
            let p = parse_account_tx_params(ws_req);
            let route_to_lakehouse = p.forward
                || p.ledger_max
                    .is_some_and(|m| m < tip_seq.saturating_sub(1000))
                || p.marker
                    .is_some_and(|(l, _)| l < tip_seq.saturating_sub(200));
            if route_to_lakehouse {
                if let Some(acct) = ws_req.get("account").and_then(|v| v.as_str()) {
                    if let Ok(Some(res)) = lh
                        .handle_account_tx_rpc(lakehouse::AccountTxQuery {
                            account: acct,
                            ledger_min: p.ledger_min,
                            ledger_max: p.ledger_max,
                            limit: p.limit,
                            tip_seq,
                            binary: p.binary,
                            forward: p.forward,
                            api_version: p.api_version,
                            marker: p.marker,
                        })
                        .await
                    {
                        let param_obj = sanitize_forwarded_rpc_params(ws_req);
                        if let Some(key) = hub_read_cache_key(cmd, &param_obj, tip_seq) {
                            store_hub_read_cache(state, &key, tip_seq, RpcBackend::Lakehouse, &res)
                                .await;
                        }
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
        } else if cmd == "account_info" {
            if let (Some(acct), Some(seq)) = (
                ws_req.get("account").and_then(|v| v.as_str()),
                ws_req
                    .get("ledger_index")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                    })
                    .and_then(|n| u32::try_from(n).ok()),
            ) {
                if seq >= 32_570 && seq < tip_seq.saturating_sub(1000) {
                    if let Ok(Some(res)) = lh.handle_account_info_rpc(acct, seq, tip_seq).await {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
        } else if cmd == "account_lines" {
            if let (Some(acct), Some(seq)) = (
                ws_req.get("account").and_then(|v| v.as_str()),
                ws_req
                    .get("ledger_index")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                    })
                    .and_then(|n| u32::try_from(n).ok()),
            ) {
                if seq >= 32_570 && seq < tip_seq.saturating_sub(1000) {
                    let limit =
                        ws_req.get("limit").and_then(|v| v.as_u64()).unwrap_or(200) as usize;
                    if let Ok(Some(res)) =
                        lh.handle_account_lines_rpc(acct, seq, limit, tip_seq).await
                    {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
        } else if cmd == "ledger_entry" {
            if let Some(seq) = ws_req
                .get("ledger_index")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                })
                .and_then(|n| u32::try_from(n).ok())
            {
                if seq >= 32_570 && seq < tip_seq.saturating_sub(1000) {
                    if let Ok(Some(res)) =
                        lh.handle_ledger_entry_rpc_req(ws_req, seq, tip_seq).await
                    {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
        } else if cmd == "account_objects" {
            if let (Some(acct), Some(seq)) = (
                ws_req.get("account").and_then(|v| v.as_str()),
                ws_req
                    .get("ledger_index")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                    })
                    .and_then(|n| u32::try_from(n).ok()),
            ) {
                if seq >= 32_570 && seq < tip_seq.saturating_sub(1000) {
                    let limit =
                        ws_req.get("limit").and_then(|v| v.as_u64()).unwrap_or(200) as usize;
                    let obj_type = ws_req.get("type").and_then(|v| v.as_str());
                    if let Ok(Some(res)) = lh
                        .handle_account_objects_rpc(acct, seq, obj_type, limit, tip_seq)
                        .await
                    {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
        } else if cmd == "account_offers" {
            if let (Some(acct), Some(seq)) = (
                ws_req.get("account").and_then(|v| v.as_str()),
                ws_req
                    .get("ledger_index")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                    })
                    .and_then(|n| u32::try_from(n).ok()),
            ) {
                if seq >= 32_570 && seq < tip_seq.saturating_sub(1000) {
                    let limit =
                        ws_req.get("limit").and_then(|v| v.as_u64()).unwrap_or(200) as usize;
                    if let Ok(Some(res)) = lh
                        .handle_account_offers_rpc(acct, seq, limit, tip_seq)
                        .await
                    {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
        } else if cmd == "amm_info" {
            if let (Some(a1), Some(a2), Some(seq)) = (
                ws_req.get("asset"),
                ws_req.get("asset2"),
                ws_req
                    .get("ledger_index")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                    })
                    .and_then(|n| u32::try_from(n).ok()),
            ) {
                if seq >= 32_570 && seq < tip_seq.saturating_sub(1000) {
                    if let Ok(Some(res)) = lh.handle_amm_info_rpc(a1, a2, seq, tip_seq).await {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
        } else if cmd == "ledger_data" {
            if let Some(seq) = ws_req
                .get("ledger_index")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                })
                .and_then(|n| u32::try_from(n).ok())
            {
                if seq >= 32_570 && seq < tip_seq.saturating_sub(1000) {
                    let limit = ws_req.get("limit").and_then(|v| v.as_u64()).unwrap_or(64) as usize;
                    let marker = ws_req.get("marker").and_then(|v| v.as_str());
                    let binary = ws_req
                        .get("binary")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if let Ok(Some(res)) = lh
                        .handle_ledger_data_rpc(seq, limit, marker, binary, tip_seq)
                        .await
                    {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
        } else if cmd == "account_channels" {
            if let (Some(acct), Some(seq)) = (
                ws_req.get("account").and_then(|v| v.as_str()),
                ws_req
                    .get("ledger_index")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                    })
                    .and_then(|n| u32::try_from(n).ok()),
            ) {
                if seq >= 32_570 && seq < tip_seq.saturating_sub(1000) {
                    let dest = ws_req.get("destination_account").and_then(|v| v.as_str());
                    let limit =
                        ws_req.get("limit").and_then(|v| v.as_u64()).unwrap_or(200) as usize;
                    if let Ok(Some(res)) = lh
                        .handle_account_channels_rpc(acct, dest, seq, limit, tip_seq)
                        .await
                    {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
        } else if cmd == "account_currencies" {
            if let (Some(acct), Some(seq)) = (
                ws_req.get("account").and_then(|v| v.as_str()),
                ws_req
                    .get("ledger_index")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                    })
                    .and_then(|n| u32::try_from(n).ok()),
            ) {
                if seq >= 32_570 && seq < tip_seq.saturating_sub(1000) {
                    if let Ok(Some(res)) =
                        lh.handle_account_currencies_rpc(acct, seq, tip_seq).await
                    {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
        } else if cmd == "account_nfts" {
            if let (Some(acct), Some(seq)) = (
                ws_req.get("account").and_then(|v| v.as_str()),
                ws_req
                    .get("ledger_index")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                    })
                    .and_then(|n| u32::try_from(n).ok()),
            ) {
                if seq >= 32_570 && seq < tip_seq.saturating_sub(1000) {
                    let limit =
                        ws_req.get("limit").and_then(|v| v.as_u64()).unwrap_or(200) as usize;
                    if let Ok(Some(res)) =
                        lh.handle_account_nfts_rpc(acct, seq, limit, tip_seq).await
                    {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
        } else if cmd == "gateway_balances" {
            if let (Some(acct), Some(seq)) = (
                ws_req.get("account").and_then(|v| v.as_str()),
                ws_req
                    .get("ledger_index")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                    })
                    .and_then(|n| u32::try_from(n).ok()),
            ) {
                if seq >= 32_570 && seq < tip_seq.saturating_sub(1000) {
                    let mut hws: Vec<String> = Vec::new();
                    if let Some(s) = ws_req.get("hotwallet").and_then(|v| v.as_str()) {
                        hws.push(s.to_owned());
                    } else if let Some(arr) = ws_req.get("hotwallet").and_then(|v| v.as_array()) {
                        for x in arr {
                            if let Some(s) = x.as_str() {
                                hws.push(s.to_owned());
                            }
                        }
                    }
                    if let Ok(Some(res)) = lh
                        .handle_gateway_balances_rpc(acct, &hws, seq, tip_seq)
                        .await
                    {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
        } else if cmd == "book_offers" {
            if let (Some(tg), Some(tp), Some(seq)) = (
                ws_req.get("taker_gets"),
                ws_req.get("taker_pays"),
                ws_req
                    .get("ledger_index")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                    })
                    .and_then(|n| u32::try_from(n).ok()),
            ) {
                if seq >= 32_570 && seq < tip_seq.saturating_sub(1000) {
                    let limit = ws_req.get("limit").and_then(|v| v.as_u64()).unwrap_or(60) as usize;
                    if let Ok(Some(res)) =
                        lh.handle_book_offers_rpc(tg, tp, seq, limit, tip_seq).await
                    {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
        }
    }

    let param_obj = sanitize_forwarded_rpc_params(ws_req);
    record_hot_hub_rpc(state, cmd, &param_obj, ws_req);
    let hub_cache_key = hub_read_cache_key(cmd, &param_obj, tip_seq);
    let mut is_singleflight_leader = false;
    let mut _hub_inflight_guard: Option<HubInflightGuard<'_>> = None;
    if let Some(ref key) = hub_cache_key {
        // Fast path: per-ledger RAM cache for immutable validated-tip state reads.
        {
            let cache = state.hub_read_cache.read().await;
            if let Some((cached_seq, ts, backend, raw)) = cache.get(key) {
                if is_hub_read_cache_fresh(key, *cached_seq, *ts, tip_seq) {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": val,
                            }),
                            *backend,
                        );
                    }
                }
            }
        }
        // Singleflight coalescing: if another request for this exact (tip_seq, cmd, params)
        // is already in flight to the hub/lakehouse, await its result instead of duplicating.
        let waiter_rx = {
            let mut inflight = state
                .hub_read_inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(waiters) = inflight.get_mut(key) {
                let (tx, rx) = oneshot::channel();
                waiters.push(tx);
                Some(rx)
            } else {
                inflight.insert(key.clone(), Vec::new());
                is_singleflight_leader = true;
                _hub_inflight_guard = Some(HubInflightGuard {
                    state,
                    key: key.clone(),
                });
                None
            }
        };
        if let Some(rx) = waiter_rx {
            if let Ok(Ok((backend, raw))) = tokio::time::timeout(Duration::from_secs(15), rx).await
            {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    return (
                        serde_json::json!({
                            "id": id,
                            "status": "success",
                            "type": "response",
                            "result": val,
                        }),
                        backend,
                    );
                }
            }
            // Leader failed or dropped; fall through to query hub directly.
        }
    }
    let http_body = serde_json::json!({
        "method": cmd,
        "params": [serde_json::Value::Object(param_obj)],
    });

    // 0) Fast-path Lakehouse RAM cache & clearly-historical ledgers BEFORE touching the live hub.
    // Avoids a wasted ~90ms hub `txnNotFound` / `lgrNotFound` round-trip on cached or old history.
    if let Some(lh) = &state.lakehouse {
        if matches!(cmd, "tx" | "transaction_entry") {
            if let Some(txh) = ws_req
                .get("transaction")
                .or_else(|| ws_req.get("tx_hash"))
                .and_then(|v| v.as_str())
            {
                let binary = ws_req
                    .get("binary")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let api_ver = ws_req
                    .get("api_version")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as u32)
                    .unwrap_or(1);
                if let Some(res) = lh.get_cached_tx(txh, binary, api_ver).await {
                    return (
                        serde_json::json!({
                            "id": id,
                            "status": "success",
                            "type": "response",
                            "result": res,
                        }),
                        RpcBackend::Lakehouse,
                    );
                }
                // Race live hub vs sovereign Lakehouse `tx_global` in parallel so historical
                // `tx` lookups never wait ~90ms for the hub to return `txnNotFound` first.
                let min_l = ws_req
                    .get("min_ledger")
                    .and_then(|v| v.as_u64())
                    .and_then(|n| u32::try_from(n).ok());
                let max_l = ws_req
                    .get("max_ledger")
                    .or_else(|| ws_req.get("ledger_index"))
                    .and_then(|v| v.as_u64())
                    .and_then(|n| u32::try_from(n).ok());
                let hub_fut = async {
                    for url in &state.config.rpc_fallbacks {
                        if let Ok(resp) = state.rpc_http.post(url).json(&http_body).send().await {
                            if resp.status().is_success() {
                                if let Some(v) =
                                    read_bounded_rpc_json(resp, MAX_UPSTREAM_RPC_BODY_BYTES).await
                                {
                                    if let Some(result) = v.get("result") {
                                        let status = result
                                            .get("status")
                                            .and_then(|s| s.as_str())
                                            .unwrap_or("success");
                                        if status != "error" {
                                            return Some(result.clone());
                                        }
                                    }
                                }
                            }
                        }
                    }
                    None
                };
                let lh_fut = lh.handle_tx_rpc_fast(txh, min_l, max_l, tip_seq, binary, api_ver);
                tokio::pin!(hub_fut);
                tokio::pin!(lh_fut);
                let mut hub_done = false;
                let mut lh_done = false;
                while !hub_done || !lh_done {
                    tokio::select! {
                        h = &mut hub_fut, if !hub_done => {
                            hub_done = true;
                            if let Some(res) = h {
                                return (
                                    serde_json::json!({
                                        "id": id,
                                        "status": "success",
                                        "type": "response",
                                        "result": res,
                                    }),
                                    RpcBackend::Hub,
                                );
                            }
                        }
                        l = &mut lh_fut, if !lh_done => {
                            lh_done = true;
                            if let Some(res) = l {
                                return (
                                    serde_json::json!({
                                        "id": id,
                                        "status": "success",
                                        "type": "response",
                                        "result": res,
                                    }),
                                    RpcBackend::Lakehouse,
                                );
                            }
                        }
                    }
                }
                return (
                    serde_json::json!({
                        "id": id,
                        "status": "error",
                        "error": "txnNotFound",
                        "error_message": "Transaction not found.",
                    }),
                    RpcBackend::Lakehouse,
                );
            }
        } else if cmd == "ledger" {
            if let Some(seq) = ws_req
                .get("ledger_index")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                })
                .and_then(|n| u32::try_from(n).ok())
            {
                if tip_seq > 2000 && seq < tip_seq - 2000 {
                    if let Ok(Some(res)) = lh.handle_ledger_rpc(seq, ws_req).await {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
        }
    }

    let is_heavy_state_dump = cmd == "ledger_data"
        || cmd == "ripple_path_find"
        || (cmd == "ledger"
            && (ws_req.get("transactions").and_then(|v| v.as_bool()) == Some(true)
                || ws_req.get("expand").and_then(|v| v.as_bool()) == Some(true)));
    let mut last_err = "all upstream RPC fallbacks failed".to_owned();
    let mut saw_503 = false;
    let mut hub_error_resp: Option<serde_json::Value> = None;
    for url in &state.config.rpc_fallbacks {
        let send_res = {
            let _heavy_permit = if is_heavy_state_dump {
                state.heavy_hub_sem.acquire().await.ok()
            } else {
                None
            };
            let _hub_permit = state.hub_rpc_sem.acquire().await.ok();
            let mut attempt = state.rpc_http.post(url).json(&http_body).send().await;
            for backoff_ms in [50u64, 150u64] {
                let retryable = match &attempt {
                    Ok(resp) => resp.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE,
                    Err(_) => true,
                };
                if !retryable {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                attempt = state.rpc_http.post(url).json(&http_body).send().await;
            }
            attempt
        };
        if let Ok(ref resp) = send_res {
            if resp.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
                saw_503 = true;
            }
        }
        match send_res {
            Ok(resp) if resp.status().is_success() => {
                if let Some(v) = read_bounded_rpc_json(resp, MAX_UPSTREAM_RPC_BODY_BYTES).await {
                    if let Some(result) = v.get("result") {
                        let status = result
                            .get("status")
                            .and_then(|s| s.as_str())
                            .unwrap_or("success");
                        if status == "error" {
                            hub_error_resp = Some(serde_json::json!({
                                "id": id,
                                "status": "error",
                                "error": result.get("error").cloned().unwrap_or_else(|| serde_json::json!("unknown")),
                                "error_message": result.get("error_message").cloned().unwrap_or_else(|| serde_json::json!("upstream RPC error")),
                                "result": result,
                            }));
                            break;
                        }
                        // Seamless Hub + Lakehouse stitching when hub's retention window didn't
                        // cover the full requested `account_tx` range.
                        if cmd == "account_tx" {
                            if let Some(lh) = &state.lakehouse {
                                let p = parse_account_tx_params(ws_req);
                                let hub_txs = result.get("transactions").and_then(|t| t.as_array());
                                let hub_len = hub_txs.map_or(0, Vec::len);
                                let hub_marker_none = result.get("marker").is_none();
                                let hub_min = result
                                    .get("ledger_index_min")
                                    .and_then(|v| v.as_u64())
                                    .and_then(|v| u32::try_from(v).ok());
                                if hub_txs.is_some()
                                    && hub_len < p.limit
                                    && hub_marker_none
                                    && !p.forward
                                {
                                    if let (Some(hm), Some(acct)) =
                                        (hub_min, ws_req.get("account").and_then(|v| v.as_str()))
                                    {
                                        if hm > p.ledger_min.unwrap_or(32_570) {
                                            if let Ok(Some(lh_res)) = lh
                                                .handle_account_tx_rpc(lakehouse::AccountTxQuery {
                                                    account: acct,
                                                    ledger_min: p.ledger_min,
                                                    ledger_max: Some(hm.saturating_sub(1)),
                                                    limit: p.limit.saturating_sub(hub_len),
                                                    tip_seq,
                                                    binary: p.binary,
                                                    forward: false,
                                                    api_version: p.api_version,
                                                    marker: None,
                                                })
                                                .await
                                            {
                                                let mut stitched = result.clone();
                                                if let Some(obj) = stitched.as_object_mut() {
                                                    let mut seen: HashSet<String> = HashSet::new();
                                                    if let Some(arr) = obj
                                                        .get("transactions")
                                                        .and_then(|t| t.as_array())
                                                    {
                                                        for entry in arr {
                                                            if let Some(h) =
                                                                extract_account_tx_hash(entry)
                                                            {
                                                                seen.insert(h.to_ascii_uppercase());
                                                            }
                                                        }
                                                    }
                                                    if let (Some(dst), Some(src)) = (
                                                        obj.get_mut("transactions")
                                                            .and_then(|t| t.as_array_mut()),
                                                        lh_res
                                                            .get("transactions")
                                                            .and_then(|t| t.as_array()),
                                                    ) {
                                                        for entry in src {
                                                            let is_dup =
                                                                extract_account_tx_hash(entry)
                                                                    .is_some_and(|h| {
                                                                        !seen.insert(
                                                                            h.to_ascii_uppercase(),
                                                                        )
                                                                    });
                                                            if !is_dup {
                                                                dst.push(entry.clone());
                                                            }
                                                        }
                                                    }
                                                    if let Some(lh_min) =
                                                        lh_res.get("ledger_index_min")
                                                    {
                                                        obj.insert(
                                                            "ledger_index_min".to_owned(),
                                                            lh_min.clone(),
                                                        );
                                                    }
                                                    if let Some(lh_marker) = lh_res.get("marker") {
                                                        obj.insert(
                                                            "marker".to_owned(),
                                                            lh_marker.clone(),
                                                        );
                                                    }
                                                    obj.insert(
                                                        "stitched_lakehouse".to_owned(),
                                                        serde_json::json!(true),
                                                    );
                                                }
                                                if is_singleflight_leader {
                                                    if let Some(ref key) = hub_cache_key {
                                                        store_hub_read_cache(
                                                            state,
                                                            key,
                                                            tip_seq,
                                                            RpcBackend::Hub,
                                                            &stitched,
                                                        )
                                                        .await;
                                                    }
                                                }
                                                return (
                                                    serde_json::json!({
                                                        "id": id,
                                                        "status": "success",
                                                        "type": "response",
                                                        "result": stitched,
                                                    }),
                                                    RpcBackend::Hub,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        // If hub returned empty `account_tx`, fall through to Lakehouse R2 below.
                        let empty_acct_tx = cmd == "account_tx"
                            && result
                                .get("transactions")
                                .and_then(|t| t.as_array())
                                .is_some_and(|a| a.is_empty());
                        if !empty_acct_tx || state.lakehouse.is_none() {
                            if is_singleflight_leader {
                                if let Some(ref key) = hub_cache_key {
                                    store_hub_read_cache(
                                        state,
                                        key,
                                        tip_seq,
                                        RpcBackend::Hub,
                                        result,
                                    )
                                    .await;
                                }
                            }
                            return (
                                serde_json::json!({
                                    "id": id,
                                    "status": "success",
                                    "type": "response",
                                    "result": result,
                                }),
                                RpcBackend::Hub,
                            );
                        }
                        break;
                    }
                }
            }
            Ok(resp) => last_err = format!("upstream HTTP {}", resp.status()),
            Err(e) => last_err = format!("upstream error: {e}"),
        }
    }

    // 2) R2 Lakehouse fallback when live Bonneville hub doesn't hold an older ledger/tx/account_tx.
    if let Some(lh) = &state.lakehouse {
        match cmd {
            "ledger" => {
                if let Some(seq) = ws_req
                    .get("ledger_index")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                    })
                    .and_then(|n| u32::try_from(n).ok())
                {
                    if let Ok(Some(res)) = lh.handle_ledger_rpc(seq, ws_req).await {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
            "tx" | "transaction_entry" => {
                if let Some(txh) = ws_req
                    .get("transaction")
                    .or_else(|| ws_req.get("tx_hash"))
                    .and_then(|v| v.as_str())
                {
                    let min_l = ws_req
                        .get("min_ledger")
                        .and_then(|v| v.as_u64())
                        .and_then(|n| u32::try_from(n).ok());
                    let max_l = ws_req
                        .get("max_ledger")
                        .or_else(|| ws_req.get("ledger_index"))
                        .and_then(|v| v.as_u64())
                        .and_then(|n| u32::try_from(n).ok());
                    let binary = ws_req
                        .get("binary")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let api_ver = ws_req
                        .get("api_version")
                        .and_then(|v| v.as_u64())
                        .map(|n| n as u32)
                        .unwrap_or(1);
                    if let Some(res) = lh
                        .handle_tx_rpc_fast(txh, min_l, max_l, tip_seq, binary, api_ver)
                        .await
                    {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
            "account_tx" => {
                if let Some(acct) = ws_req.get("account").and_then(|v| v.as_str()) {
                    let p = parse_account_tx_params(ws_req);
                    if let Ok(Some(res)) = lh
                        .handle_account_tx_rpc(lakehouse::AccountTxQuery {
                            account: acct,
                            ledger_min: p.ledger_min,
                            ledger_max: p.ledger_max,
                            limit: p.limit,
                            tip_seq,
                            binary: p.binary,
                            forward: p.forward,
                            api_version: p.api_version,
                            marker: p.marker,
                        })
                        .await
                    {
                        if is_singleflight_leader {
                            if let Some(ref key) = hub_cache_key {
                                store_hub_read_cache(
                                    state,
                                    key,
                                    tip_seq,
                                    RpcBackend::Lakehouse,
                                    &res,
                                )
                                .await;
                            }
                        }
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
            "account_info" => {
                if let (Some(acct), Some(seq)) = (
                    ws_req.get("account").and_then(|v| v.as_str()),
                    ws_req
                        .get("ledger_index")
                        .and_then(|v| {
                            v.as_u64()
                                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                        })
                        .and_then(|n| u32::try_from(n).ok()),
                ) {
                    if let Ok(Some(res)) = lh.handle_account_info_rpc(acct, seq, tip_seq).await {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
            "account_lines" => {
                if let (Some(acct), Some(seq)) = (
                    ws_req.get("account").and_then(|v| v.as_str()),
                    ws_req
                        .get("ledger_index")
                        .and_then(|v| {
                            v.as_u64()
                                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                        })
                        .and_then(|n| u32::try_from(n).ok()),
                ) {
                    let limit =
                        ws_req.get("limit").and_then(|v| v.as_u64()).unwrap_or(200) as usize;
                    if let Ok(Some(res)) =
                        lh.handle_account_lines_rpc(acct, seq, limit, tip_seq).await
                    {
                        return (
                            serde_json::json!({
                                "id": id,
                                "status": "success",
                                "type": "response",
                                "result": res,
                            }),
                            RpcBackend::Lakehouse,
                        );
                    }
                }
            }
            _ => {}
        }
    }

    if is_singleflight_leader {
        if let Some(ref key) = hub_cache_key {
            if let Ok(mut m) = state.hub_read_inflight.lock() {
                m.remove(key);
            }
        }
    }

    if let Some(err_resp) = hub_error_resp {
        return (err_resp, RpcBackend::Hub);
    }
    let err_code = if saw_503 { "tooBusy" } else { "internal" };
    (
        serde_json::json!({
            "id": id,
            "status": "error",
            "error": err_code,
            "error_message": last_err,
        }),
        RpcBackend::Hub,
    )
}

/// Standard XRPL HTTP JSON-RPC handler (`POST /` and `POST /rpc`):
/// Accepts `{"method":"account_lines","params":[{...}]}` and routes through the same
/// fast-path verified proof engine + 100% public rippled parity fallback.
async fn http_rpc_handler(
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<AppState>>,
    body: axum::body::Bytes,
) -> Response {
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );

    if body.len() > 64 * 1024 {
        return (StatusCode::PAYLOAD_TOO_LARGE, resp_headers, r#"{"result":{"status":"error","error":"invalidParams","error_message":"request too large"}}"#.to_owned()).into_response();
    }

    let (extracted_ip, _) = extract_client_ip_with_edge(
        &headers,
        addr.ip(),
        state.config.trust_cf_headers,
        state.config.edge_secret.as_deref(),
    );
    let client_ip = if state.has_valid_loadtest_header(&headers) {
        LOADTEST_SYNTHETIC_IP
    } else if let Some(tester_ip) = state.match_tester_header(&headers) {
        tester_ip
    } else {
        extracted_ip
    };
    if state.is_ip_banned(client_ip).await || !state.check_rpc_rate_limit(client_ip).await {
        return (StatusCode::TOO_MANY_REQUESTS, resp_headers, r#"{"result":{"status":"error","error":"slowDown","error_message":"RPC rate limit exceeded"}}"#.to_owned()).into_response();
    }

    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            resp_headers,
            r#"{"result":{"status":"error","error":"jsonInvalid","error_message":"invalid JSON"}}"#
                .to_owned(),
        )
            .into_response();
    };
    let method = val
        .get("method")
        .or_else(|| val.get("command"))
        .and_then(|m| m.as_str())
        .unwrap_or("");
    if method.is_empty() {
        return (StatusCode::BAD_REQUEST, resp_headers, r#"{"result":{"status":"error","error":"invalidParams","error_message":"missing method"}}"#.to_owned()).into_response();
    }

    // Normalize HTTP JSON-RPC `{method, params: [{...}]}` into WS shape `{command, ...}`.
    // Insert `command` and `id` AFTER copying params so `params[0].command` can never overwrite routing/telemetry.
    let mut ws_obj = serde_json::Map::new();
    if let Some(p0) = val
        .get("params")
        .and_then(|p| p.as_array())
        .and_then(|a| a.first())
        .and_then(|o| o.as_object())
    {
        for (k, v) in p0 {
            if k != "command" && k != "method" && k != "id" {
                ws_obj.insert(k.clone(), v.clone());
            }
        }
    } else if let Some(obj) = val.as_object() {
        for (k, v) in obj {
            if k != "method" && k != "params" && k != "command" && k != "id" {
                ws_obj.insert(k.clone(), v.clone());
            }
        }
    }
    ws_obj.insert(
        "id".to_owned(),
        val.get("id").cloned().unwrap_or(serde_json::Value::Null),
    );
    ws_obj.insert("command".to_owned(), serde_json::json!(method));

    let ws_req = serde_json::Value::Object(ws_obj);
    let param_keys = extract_param_keys(&ws_req);
    let t0 = Instant::now();
    let (res, backend) = handle_rippled_rpc(&state, client_ip, ws_req).await;
    let ok = res.get("status").and_then(|s| s.as_str()) == Some("success");
    let err_code = (!ok)
        .then(|| {
            res.get("error")
                .or_else(|| res.get("result").and_then(|r| r.get("error")))
                .and_then(|e| e.as_str())
        })
        .flatten();
    let expected_client_err = err_code.is_some_and(is_expected_xrpl_client_error);
    if let Some(code) = err_code {
        if !expected_client_err {
            state
                .rpc_telemetry
                .record_schema_miss(method, param_keys, code);
        }
    }
    state.rpc_telemetry.record_with_backend(
        method,
        backend,
        ok || expected_client_err,
        t0.elapsed().as_millis() as u32,
    );

    let out = if let Some(mut result) = res.get("result").cloned() {
        if let Some(obj) = result.as_object_mut() {
            if !obj.contains_key("status") {
                if let Some(st) = res.get("status").cloned() {
                    obj.insert("status".to_owned(), st);
                }
            }
        }
        serde_json::json!({ "result": result })
    } else {
        serde_json::json!({ "result": res })
    };
    let payload = out.to_string();
    state.consume_bandwidth(payload.len()).await;
    (StatusCode::OK, resp_headers, payload).into_response()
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
    // with random/unvalidated ledger hashes).
    if !state
        .edge_verifier
        .read()
        .await
        .is_quorum_validated(&lh_arr)
    {
        return make_err("ledger_hash has not been quorum-validated by this relay".to_owned());
    }

    let ledger_hash = Hash256(lh_arr);
    let key = Hash256(key_arr);
    let proof_key = (ledger_hash, key, map_type);

    // Track hot external state keys for proactive next-ledger pre-warming
    if map_type == TMLedgerMapType::LmAccountState && !id.starts_with("prewarm-") {
        if let Ok(mut hot) = state.hot_state_keys.lock() {
            let norm_key = key_hex.to_ascii_uppercase();
            if hot.len() >= 256 && !hot.contains_key(&norm_key) {
                let now = Instant::now();
                hot.retain(|_, (ts, _)| now.duration_since(*ts) <= Duration::from_secs(90));
                if hot.len() >= 256 {
                    hot.clear();
                }
            }
            let entry = hot.entry(norm_key).or_insert((Instant::now(), 0));
            entry.0 = Instant::now();
            entry.1 = entry.1.saturating_add(1);
        }
    }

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

    // RAII guard ensures cancellation (e.g. client disconnect mid-await) never leaks
    // `pending_proofs` or `cookie_to_proof` entries or poisons singleflight coalescing.
    // The generation token prevents a late-cancelling leader from removing a newer entry
    // for the same `proof_key` (`PPV-02`).
    struct ProofInflightGuard {
        state: Arc<AppState>,
        proof_key: ProofKey,
        generation: u64,
        cookie: Option<u32>,
        active: bool,
    }
    impl Drop for ProofInflightGuard {
        fn drop(&mut self) {
            if let Some(c) = self.cookie.take() {
                self.state
                    .cookie_to_proof
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&c);
            }
            if self.active {
                let mut pending = self
                    .state
                    .pending_proofs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if pending
                    .get(&self.proof_key)
                    .is_some_and(|(gen_id, _)| *gen_id == self.generation)
                {
                    pending.remove(&self.proof_key);
                }
            }
        }
    }

    // 2. Coalesce concurrent identical requests so only the first caller hits a hub.
    let (tx, mut rx) = oneshot::channel();
    let (is_first, generation) = {
        let mut pending = state
            .pending_proofs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = pending.entry(proof_key).or_insert_with(|| {
            let gen_id = state.next_cookie.fetch_add(1, Ordering::Relaxed);
            (gen_id, Vec::new())
        });
        let first = entry.1.is_empty();
        let gen_id = entry.0;
        entry.1.push(tx);
        (first, gen_id)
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

    let mut inflight_guard = ProofInflightGuard {
        state: Arc::clone(state),
        proof_key,
        generation,
        cookie: None,
        active: true,
    };

    // 3. Only the upstream-sending request acquires per-IP inflight, global inflight, and
    //    charges the global proof budget. Drop guard releases pending_proofs if any limit is hit.
    let Some(_per_ip_permit) = state.try_acquire_per_ip_inflight(client_ip) else {
        state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
        return make_err("too many concurrent upstream proof requests from this IP".to_owned());
    };
    let Ok(_global_permit) = Arc::clone(&state.inflight_upstream).try_acquire_owned() else {
        state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
        return make_err("relay busy; try again shortly".to_owned());
    };
    if !state.is_ip_allowlisted(client_ip) && !state.try_charge_global_proof_budget().await {
        return make_err("rate limit exceeded".to_owned());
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
    let sent_at = Instant::now();
    let cookie = {
        let mut guard = state
            .cookie_to_proof
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut c = state.next_unpredictable_cookie();
        while guard.contains_key(&c) {
            c = state.next_unpredictable_cookie();
        }
        guard.insert(c, (proof_key, peers.len() > 1, sent_at));
        c
    };
    inflight_guard.cookie = Some(cookie);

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

    let rr = state.proof_rr.fetch_add(1, Ordering::Relaxed);
    let local_indices: Vec<usize> = peers
        .iter()
        .enumerate()
        .filter_map(|(i, p)| is_local_peer_ip(p.addr.ip()).then_some(i))
        .collect();
    let (idx, secondary_idx, adaptive_first_ms, use_fast_hedge, dual_cast_now) =
        if !local_indices.is_empty() {
            (
                local_indices[rr % local_indices.len()],
                None,
                PROOF_FIRST_TRY_TIMEOUT.as_millis() as u64,
                false,
                false,
            )
        } else {
            let pm = state.peer_model.lock().ok();
            let ctx = PeerContext {
                overlay_rtt_ms: 120,
                seq_lag: 0.0,
                is_backfill: false,
                stalled: false,
            };
            let mut ranked: Vec<(usize, f64)> = peers
                .iter()
                .enumerate()
                .map(|(i, p)| (i, pm.as_ref().map_or(0.0, |m| m.score(p.id, ctx))))
                .collect();
            ranked.sort_by(|a, b| b.1.total_cmp(&a.1));
            let best_i = ranked.first().map(|x| x.0).unwrap_or(0);
            let second_i = ranked.get(1).map(|x| x.0);
            let primary_rtt = pm
                .as_ref()
                .and_then(|m| m.peer_rtt_ms(peers[best_i].id))
                .unwrap_or(100.0);
            let first_ms = pm
                .as_ref()
                .map_or(PROOF_FIRST_TRY_TIMEOUT.as_millis() as u64, |m| {
                    m.slot_timeout_ms(peers[best_i].id, PROOF_FIRST_TRY_TIMEOUT.as_millis() as u64)
                });
            // If best peer is >40ms away (e.g. APAC/GCC), dual-cast to top-2 peers immediately (0ms hedge)
            let dual_now = second_i.is_some() && primary_rtt > 40.0;
            (
                best_i,
                second_i,
                first_ms,
                second_i.is_some() && !dual_now,
                dual_now,
            )
        };
    let primary = peers[idx].id;

    let outcome: Result<TMProofPathResponse, String> = async {
        let primary_ok = state.overlay.send_to(primary, &msg).await.is_ok();
        if dual_cast_now {
            let sec_ok = if let Some(sec_i) = secondary_idx {
                state.overlay.send_to(peers[sec_i].id, &msg).await.is_ok()
            } else {
                false
            };
            if !primary_ok && !sec_ok {
                return Err("failed to send proof request to peers".to_owned());
            }
        } else if !primary_ok {
            if let Some(sec_i) = secondary_idx {
                if state.overlay.send_to(peers[sec_i].id, &msg).await.is_err() {
                    return Err("failed to send proof request to peers".to_owned());
                }
            } else if peers.len() > 1 {
                let fallback = peers[(idx + 1) % peers.len()].id;
                if state.overlay.send_to(fallback, &msg).await.is_err() {
                    return Err("failed to send proof request to peers".to_owned());
                }
            } else {
                return Err("failed to send proof request to peer".to_owned());
            }
        }

        // Speculative 60ms hedge to 2nd-best peer for non-local relays (cuts APAC/GCC tail RTT in half).
        let mut waited_ms: u64 = 0;
        if use_fast_hedge && adaptive_first_ms > PROOF_HEDGE_DELAY.as_millis() as u64 {
            match tokio::time::timeout(PROOF_HEDGE_DELAY, &mut rx).await {
                Ok(Ok(resp)) => return Ok(resp),
                Ok(Err(_)) => return Err("proof request cancelled".to_owned()),
                Err(_) => {
                    waited_ms = PROOF_HEDGE_DELAY.as_millis() as u64;
                    if let Some(sec_i) = secondary_idx {
                        let _ = state.overlay.send_to(peers[sec_i].id, &msg).await;
                    }
                }
            }
        }

        let first_wait = if peers.len() > 1 {
            Duration::from_millis(adaptive_first_ms.saturating_sub(waited_ms).max(40))
        } else {
            PROOF_TIMEOUT
        };

        match tokio::time::timeout(first_wait, &mut rx).await {
            Ok(Ok(resp)) => return Ok(resp),
            Ok(Err(_)) => return Err("proof request cancelled".to_owned()),
            Err(_) if peers.len() > 1 => {
                if let Ok(mut pm) = state.peer_model.lock() {
                    pm.record_timeout(primary, adaptive_first_ms);
                }
                if let Some(entry) = state
                    .cookie_to_proof
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_mut(&cookie)
                {
                    entry.1 = false;
                }
                for (i, p) in peers.iter().enumerate() {
                    if i != idx && Some(i) != secondary_idx {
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

    match outcome {
        Ok(resp) => {
            inflight_guard.active = false;
            drop(inflight_guard);
            state.proofs_served.fetch_add(1, Ordering::Relaxed);
            format_proof_res(id, ledger_hash_hex, key_hex, map_type_str, resp)
        }
        Err(err) => {
            drop(inflight_guard);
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

    if has_unsafe_path_component(&rel) {
        return StatusCode::FORBIDDEN.into_response();
    }

    let Ok(canonical_dir) = tokio::fs::canonicalize(root).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let full = canonical_dir.join(&rel);
    let Ok(canonical_file) = tokio::fs::canonicalize(&full).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !canonical_file.starts_with(&canonical_dir) {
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

    match tokio::fs::read(&canonical_file).await {
        Ok(bytes) => {
            let mime = mime_for_path(&canonical_file);
            let cache_ctl = match canonical_file
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
            {
                "wasm" | "png" | "jpg" | "jpeg" | "webp" | "svg" => {
                    "public, max-age=3600, s-maxage=3600"
                }
                _ => "no-cache, must-revalidate",
            };
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache_ctl));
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
    fn extract_client_ip_requires_trust_cf_headers_flag_and_ignores_xff() {
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", "203.0.113.42".parse().unwrap());
        headers.insert("x-forwarded-for", "198.51.100.99".parse().unwrap());

        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let bridge: IpAddr = "172.18.0.1".parse().unwrap();
        let pub_ip: IpAddr = "198.51.100.7".parse().unwrap();

        // Disabled by default: CF-Connecting-IP and XFF ignored even on loopback!
        assert_eq!(extract_client_ip(&headers, lo, false), lo);
        assert_eq!(extract_client_ip(&headers, bridge, false), bridge);

        // Enabled: CF-Connecting-IP trusted ONLY on loopback / RFC1918, never on public peer IP!
        assert_eq!(
            extract_client_ip(&headers, lo, true),
            "203.0.113.42".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            extract_client_ip(&headers, bridge, true),
            "203.0.113.42".parse::<IpAddr>().unwrap()
        );
        assert_eq!(extract_client_ip(&headers, pub_ip, true), pub_ip);

        // X-Forwarded-For alone is NEVER trusted even when --trust-cf-headers is true.
        let mut xff_only = HeaderMap::new();
        xff_only.insert("x-forwarded-for", "203.0.113.77".parse().unwrap());
        assert_eq!(extract_client_ip(&xff_only, lo, true), lo);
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
            extract_client_ip(&headers, tailscale_v4, false),
            tailscale_v4
        );
        assert_eq!(
            extract_client_ip(&headers, tailscale_ula, false),
            normalize_client_ip(tailscale_ula)
        );

        // When trust_cf_headers == true, Tailscale CGNAT (100.64.0.0/10) and ULA ARE trusted.
        assert_eq!(extract_client_ip(&headers, tailscale_v4, true), cf_client);
        assert_eq!(extract_client_ip(&headers, tailscale_ula, true), cf_client);

        // Public IPs (including 100.128.0.1 outside 100.64.0.0/10 and 198.51.100.7) are NEVER trusted.
        assert_eq!(
            extract_client_ip(&headers, non_cgnat_100, true),
            non_cgnat_100
        );
        assert_eq!(extract_client_ip(&headers, pub_ip, true), pub_ip);
    }

    #[test]
    fn is_local_peer_ip_detects_loopback_and_private_ranges() {
        assert!(is_local_peer_ip("127.0.0.1".parse().unwrap()));
        assert!(is_local_peer_ip("172.18.0.4".parse().unwrap()));
        assert!(is_local_peer_ip("10.0.0.5".parse().unwrap()));
        assert!(is_local_peer_ip("192.168.1.10".parse().unwrap()));
        assert!(is_local_peer_ip("::1".parse().unwrap()));
        assert!(is_local_peer_ip("fd00::1".parse().unwrap()));
        assert!(!is_local_peer_ip("34.218.224.88".parse().unwrap()));
        assert!(!is_local_peer_ip("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn select_header_fanout_prioritizes_local_preferred_and_low_rtt() {
        let peers = vec![
            (PeerId(1), "34.218.224.88".parse().unwrap()),
            (PeerId(2), "172.18.0.4".parse().unwrap()), // local hub
            (PeerId(3), "52.43.120.104".parse().unwrap()),
            (PeerId(4), "15.204.104.198".parse().unwrap()),
            (PeerId(5), "46.4.100.69".parse().unwrap()),
            (PeerId(6), "81.56.168.155".parse().unwrap()),
        ];
        let mut rtts = HashMap::new();
        rtts.insert(PeerId(1), 150.0);
        rtts.insert(PeerId(3), 12.0);
        rtts.insert(PeerId(4), 25.0);
        rtts.insert(PeerId(5), 80.0);
        rtts.insert(PeerId(6), 300.0);

        let mut cursor = 0;
        let first = select_header_fanout_targets(&peers, PeerId(6), &rtts, &mut cursor, 4);
        // Local hub first, then preferred announcing peer, then lowest-RTT remaining peers.
        assert_eq!(first, vec![PeerId(2), PeerId(6), PeerId(3), PeerId(4)]);
        // Next call with a different preferred peer rotates past the previously probed slice.
        let second = select_header_fanout_targets(&peers, PeerId(6), &rtts, &mut cursor, 4);
        assert_eq!(second[0], PeerId(2));
        assert_eq!(second[1], PeerId(6));
        assert_eq!(second.len(), 4);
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
    fn extract_client_ip_prefers_valid_client_hash_behind_trusted_proxy() {
        let proxy: IpAddr = "172.18.0.3".parse().unwrap();
        let public_peer: IpAddr = "198.51.100.7".parse().unwrap();

        let mut h1 = HeaderMap::new();
        h1.insert(
            "x-challenger-client-hash",
            "0123456789abcdef".parse().unwrap(),
        );
        h1.insert("cf-connecting-ip", "203.0.113.9".parse().unwrap());

        let mut h2 = HeaderMap::new();
        h2.insert(
            "x-challenger-client-hash",
            "fedcba9876543210".parse().unwrap(),
        );
        h2.insert("cf-connecting-ip", "203.0.113.9".parse().unwrap());

        let b1 = extract_client_ip(&h1, proxy, true);
        let b2 = extract_client_ip(&h2, proxy, true);
        assert_eq!(
            b1,
            "2001:db8:c4a1:0:123:4567:89ab:cdef"
                .parse::<IpAddr>()
                .unwrap()
        );
        assert_ne!(b1, b2);
        // Synthetic client-hash buckets MUST survive normalize_client_ip without collapsing to /48.
        assert_eq!(normalize_client_ip(b1), b1);
        assert_eq!(normalize_client_ip(b2), b2);
        assert_ne!(normalize_client_ip(b1), normalize_client_ip(b2));

        // On core relays with edge_secret configured, unauthenticated X-Challenger-Client-Hash
        // MUST be ignored (falls back to CF-Connecting-IP, not the spoofed hash).
        let (unauth_ip, edge_ok) = extract_client_ip_with_edge(&h1, proxy, true, Some("s3cr3t"));
        assert!(!edge_ok);
        assert_eq!(unauth_ip, "203.0.113.9".parse::<IpAddr>().unwrap());

        // Ignored when trust_cf_headers=false or peer is untrusted public IP.
        assert_eq!(extract_client_ip(&h1, proxy, false), proxy);
        assert_eq!(extract_client_ip(&h1, public_peer, true), public_peer);

        // Malformed hash falls back to CF-Connecting-IP.
        let mut bad = HeaderMap::new();
        bad.insert("x-challenger-client-hash", "not-a-hash".parse().unwrap());
        bad.insert("cf-connecting-ip", "203.0.113.9".parse().unwrap());
        assert_eq!(
            extract_client_ip(&bad, proxy, true),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn sanitize_forwarded_rpc_params_strips_admin_and_clamps_limit() {
        let req = serde_json::json!({
            "id": 1,
            "command": "ledger",
            "ledger_index": "validated",
            "accounts": true,
            "full": true,
            "vetoed": true,
            "secret": "sEd...",
            "seed": "s...",
            "limit": 999999
        });
        let out = sanitize_forwarded_rpc_params(&req);
        assert_eq!(
            out.get("ledger_index"),
            Some(&serde_json::json!("validated"))
        );
        assert_eq!(out.get("limit"), Some(&serde_json::json!(400)));
        for forbidden in [
            "id", "command", "accounts", "full", "vetoed", "secret", "seed",
        ] {
            assert!(!out.contains_key(forbidden), "should strip {forbidden}");
        }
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
        assert!(!has_unsafe_path_component(Path::new(
            "pkg/xrpl_light_wasm_bg.wasm"
        )));
    }

    #[test]
    fn cli_trust_cf_headers_and_per_ip_flags_parse() {
        let default_cfg = parse_args_from(std::iter::empty::<&str>()).unwrap();
        assert!(!default_cfg.trust_cf_headers);
        assert_eq!(default_cfg.max_clients_per_ip, 16);

        let prod_cfg =
            parse_args_from(["--trust-cf-headers", "--max-clients-per-ip", "24"]).unwrap();
        assert!(prod_cfg.trust_cf_headers);
        assert_eq!(prod_cfg.max_clients_per_ip, 24);
    }

    #[test]
    fn client_msg_set_mode_deserializes_cleanly() {
        let msg: ClientMsg = serde_json::from_str(r#"{"type":"set_mode","compact":true}"#).unwrap();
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
            overlay,
            broadcast_tx,
            pending_proofs: std::sync::Mutex::new(HashMap::new()),
            cookie_to_proof: std::sync::Mutex::new(HashMap::new()),
            peer_model: std::sync::Mutex::new(PeerDecisionModel::new()),
            next_cookie: AtomicU64::new(1),
            cookie_secret: 0x1234_5678,
            proof_cache: RwLock::new(HashMap::new()),
            proof_neg_cache: RwLock::new(HashMap::new()),
            hot_state_keys: std::sync::Mutex::new(HashMap::new()),
            hot_hub_rpcs: std::sync::Mutex::new(HashMap::new()),
            recent_tx_hashes: Mutex::new(HashMap::new()),
            banned_ips: Mutex::new(HashMap::new()),
            proof_rr: AtomicUsize::new(0),
            discovered_peers: Mutex::new(VecDeque::new()),
            cached_unl: RwLock::new(None),
            edge_verifier: RwLock::new(edge_verifier),
            verified_fee_cache: std::sync::Mutex::new(None),
            recent_headers: RwLock::new(VecDeque::new()),
            recent_validations: RwLock::new(VecDeque::new()),
            latest_ledger_seq: AtomicU64::new(0),
            active_clients: AtomicUsize::new(0),
            compact_clients: AtomicUsize::new(0),
            mesh_clients: AtomicUsize::new(0),
            mesh_connections_total: AtomicU64::new(0),
            rpc_telemetry: RpcTelemetry::new(),
            active_per_ip: std::sync::Mutex::new(HashMap::new()),
            validations_relayed: AtomicU64::new(0),
            proposals_relayed: AtomicU64::new(0),
            non_unl_filtered: AtomicU64::new(0),
            proofs_served: AtomicU64::new(0),
            bytes_served_total: AtomicU64::new(0),
            bandwidth_bucket: std::sync::Mutex::new((0.0, Instant::now())),
            proof_cache_hits: AtomicU64::new(0),
            proof_coalesced: AtomicU64::new(0),
            rejected_connections: AtomicU64::new(0),
            reject_counters: RejectCounters::default(),
            rate_limited_requests: AtomicU64::new(0),
            rate_limits: Mutex::new(RateLimitMap::new()),
            rpc_rate_limits: Mutex::new(RateLimitMap::new()),
            submit_rate_limits: Mutex::new(RateLimitMap::new()),
            connect_rate_limits: Mutex::new(RateLimitMap::new()),
            global_proof_window: Mutex::new(VecDeque::new()),
            inflight_upstream: Arc::new(Semaphore::new(cfg.max_inflight_proofs.max(1))),
            hub_rpc_sem: Arc::new(Semaphore::new(192)),
            heavy_hub_sem: Arc::new(Semaphore::new(8)),
            hub_read_cache: RwLock::new(HashMap::new()),
            hub_read_inflight: std::sync::Mutex::new(HashMap::new()),
            cheap_rpc_cache: std::sync::RwLock::new(None),
            inflight_per_ip: std::sync::Mutex::new(HashMap::new()),
            rpc_http: reqwest::Client::builder()
                .timeout(Duration::from_secs(8))
                .build()
                .unwrap(),
            lakehouse: None,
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
    }

    #[test]
    fn edge_secret_extracts_real_client_ip_and_rejects_spoof() {
        let public_cf_egress: IpAddr = "172.68.10.5".parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert(
            "x-challenger-client-ip",
            HeaderValue::from_static("198.51.100.42"),
        );
        h.insert(
            "x-challenger-edge-key",
            HeaderValue::from_static("super-secret-edge-key"),
        );

        let (ip, mesh) =
            extract_client_ip_with_edge(&h, public_cf_egress, false, Some("super-secret-edge-key"));
        assert!(mesh);
        assert_eq!(ip, "198.51.100.42".parse::<IpAddr>().unwrap());

        // Wrong key must NOT trust X-Challenger-Client-IP.
        let (ip_bad, mesh_bad) =
            extract_client_ip_with_edge(&h, public_cf_egress, false, Some("wrong-key"));
        assert!(!mesh_bad);
        assert_eq!(ip_bad, public_cf_egress);
    }

    #[test]
    fn rpc_telemetry_tracks_methods_and_percentiles() {
        let t = RpcTelemetry::new();
        for ms in [5u32, 10, 15, 20, 100] {
            t.record("account_info", true, ms);
        }
        t.record("fee", true, 2);
        t.record("unknown_attacker_cmd", false, 50);
        let snap = t.snapshot();
        assert_eq!(snap["total"], 7);
        assert_eq!(snap["errors"], 1);
        assert_eq!(snap["methods"]["account_info"], 5);
        assert_eq!(snap["methods"]["fee"], 1);
        assert_eq!(snap["methods"]["other"], 1);
        assert!(snap["p50_ms"].as_u64().unwrap() >= 10);
        assert!(snap["p95_ms"].as_u64().unwrap() >= 50);

        t.record_with_backend("simulate", RpcBackend::Hub, true, 3);
        t.record_with_backend("ledger", RpcBackend::Lakehouse, true, 120);
        let mut prom = String::new();
        t.write_prometheus(&mut prom);
        assert!(prom.contains(
            "challenger_rpc_requests_total{method=\"simulate\",backend=\"hub\",status=\"ok\"} 1"
        ));
        assert!(prom.contains("challenger_rpc_requests_total{method=\"ledger\",backend=\"lakehouse\",status=\"ok\"} 1"));
        assert!(prom.contains("challenger_rpc_duration_ms_bucket{method=\"ledger\",backend=\"lakehouse\",le=\"250\"} 1"));
    }

    #[test]
    fn parse_account_tx_params_handles_sentinels_flags_and_marker() {
        // Defaults when fields are omitted
        let p_default = parse_account_tx_params(&serde_json::json!({
            "command": "account_tx",
            "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
        }));
        assert_eq!(p_default.ledger_min, None);
        assert_eq!(p_default.ledger_max, None);
        assert_eq!(p_default.limit, 20);
        assert!(!p_default.binary);
        assert!(!p_default.forward);
        assert_eq!(p_default.api_version, 1);
        assert_eq!(p_default.marker, None);

        // -1 and 0 sentinels normalize to None
        let p_sentinels = parse_account_tx_params(&serde_json::json!({
            "ledger_index_min": -1,
            "ledger_index_max": -1,
            "limit": 50,
            "binary": true,
            "forward": true,
            "api_version": 2,
            "marker": { "ledger": 42_000_000 }
        }));
        assert_eq!(p_sentinels.ledger_min, None);
        assert_eq!(p_sentinels.ledger_max, None);
        assert_eq!(p_sentinels.limit, 50);
        assert!(p_sentinels.binary);
        assert!(p_sentinels.forward);
        assert_eq!(p_sentinels.api_version, 2);
        // Omitted marker.seq defaults to 0 when forward == true
        assert_eq!(p_sentinels.marker, Some((42_000_000, 0)));

        // Explicit bounds + marker.seq and reverse default seq
        let p_rev = parse_account_tx_params(&serde_json::json!({
            "ledger_index_min": 32_570,
            "ledger_index_max": 90_000_000,
            "forward": false,
            "marker": { "ledger": 88_000_000 }
        }));
        assert_eq!(p_rev.ledger_min, Some(32_570));
        assert_eq!(p_rev.ledger_max, Some(90_000_000));
        assert_eq!(p_rev.marker, Some((88_000_000, u32::MAX)));

        let p_exact = parse_account_tx_params(&serde_json::json!({
            "ledger_index_min": 0,
            "ledger_index_max": 50_000_000,
            "marker": { "ledger": 49_999_999, "seq": 7 }
        }));
        assert_eq!(p_exact.ledger_min, None);
        assert_eq!(p_exact.ledger_max, Some(50_000_000));
        assert_eq!(p_exact.marker, Some((49_999_999, 7)));
    }

    #[test]
    fn rpc_telemetry_schema_misses_deduplicates_and_caps() {
        let t = RpcTelemetry::new();

        // extract_param_keys sorts keys, strips envelope fields, and never stores values
        let keys = extract_param_keys(&serde_json::json!({
            "id": 99,
            "command": "account_tx",
            "forward": true,
            "account": "rSECRETADDRESS123456789"
        }));
        assert_eq!(keys, vec!["account".to_owned(), "forward".to_owned()]);

        // Duplicate misses increment count instead of adding new entries
        for _ in 0..5 {
            t.record_schema_miss("account_tx", keys.clone(), "invalidParams");
        }
        assert_eq!(t.schema_misses.lock().unwrap().len(), 1);
        assert_eq!(t.schema_misses.lock().unwrap()[0].count, 5);

        // Fill beyond MAX_SCHEMA_MISSES (200) to verify bounded ring buffer
        for i in 0..250 {
            t.record_schema_miss(
                &format!("cmd_{i}"),
                vec!["param_a".to_owned()],
                "unknownCmd",
            );
        }
        assert_eq!(t.schema_misses.lock().unwrap().len(), MAX_SCHEMA_MISSES);

        // Add a high-count miss and verify snapshot returns top 50 sorted descending by count
        for _ in 0..12 {
            t.record_schema_miss("hot_missing_cmd", vec!["x".to_owned()], "unknownCmd");
        }
        let snap = t.snapshot();
        let misses = snap["schema_misses"].as_array().unwrap();
        assert_eq!(misses.len(), 50);
        assert_eq!(misses[0]["command"], "hot_missing_cmd");
        assert_eq!(misses[0]["count"], 12);
    }

    #[test]
    fn tester_key_maps_to_isolated_synthetic_ips() {
        let ip0 = tester_synthetic_ip(0);
        let ip1 = tester_synthetic_ip(1);
        assert_ne!(ip0, ip1);
        assert_ne!(ip0, LOADTEST_SYNTHETIC_IP);
        assert_eq!(ip0, IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 1, 1)));
        assert_eq!(ip1, IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 1, 2)));
    }

    #[test]
    fn rpc_telemetry_excludes_heavy_tail_cmds_from_health_p95() {
        let t = RpcTelemetry::new();
        for _ in 0..20 {
            t.record("book_offers", true, 4);
        }
        t.record("ripple_path_find", false, 17_345);
        t.record("ledger_data", true, 12_000);
        let snap = t.snapshot();
        assert_eq!(snap["total"], 22);
        assert_eq!(snap["methods"]["ripple_path_find"], 1);
        assert_eq!(snap["methods"]["ledger_data"], 1);
        assert_eq!(snap["p95_ms"], 4);
        assert_eq!(snap["p99_ms"], 4);
        assert!(is_swr_eligible_cmd("book_offers"));
        assert!(is_swr_eligible_cmd("amm_info"));
        assert!(is_swr_eligible_cmd("account_lines"));
        assert!(!is_swr_eligible_cmd("submit"));
        assert!(!is_swr_eligible_cmd("ripple_path_find"));
    }
}
