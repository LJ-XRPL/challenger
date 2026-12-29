//! Stateless, untrusted XRPL peer-to-WebSocket relay for Challenger Light.
//!
//! Connects outbound to public XRPL hubs over `XRPL/2.3` TLS using [`xrpl_overlay::OverlayManager`],
//! fans out raw `TMValidation`, `TMManifest`, and `LedgerHeader` bytes over `/ws`, proxies
//! `TMProofPathRequest` / `TMProofPathResponse` Merkle proof lookups on demand, serves the
//! raw signed UNL JSON at `/unl` (so mobile browsers avoid CORS while still verifying the
//! publisher's signature locally in WASM), and optionally serves the static Challenger Light PWA.

// Nested Arc/Mutex/HashMap relay caches; aliases would obscure the lock hierarchy.
#![allow(clippy::type_complexity)]

mod lakehouse;
mod peer_model;
mod peers;
mod requests;
mod rpc;
mod status;
mod vpn;

use peer_model::{PeerContext, PeerDecisionModel};
use peers::{run_overlay_loop, run_peer_connector};
use requests::{handle_proof_request, handle_submit_tx, ledger_data_to_proof_response};
use rpc::{
    handle_rippled_rpc, http_rpc_handler, proxy_rippled_rpc, try_fast_ws_rpc_cache,
    try_sync_ws_cheap_cache,
};
use status::{health_handler, metrics_handler, unl_handler};

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path as AxumPath, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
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
const HTTP_CONN_TIMEOUT: Duration = Duration::from_secs(30);
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const WS_PING_INTERVAL: Duration = Duration::from_secs(25);
const WS_CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const WS_MAX_MESSAGE_BYTES: usize = 64 * 1024;
const WS_MAX_FRAME_BYTES: usize = 64 * 1024;
const WS_WRITE_BUFFER_BYTES: usize = 8 * 1024;
/// Must exceed the largest permitted upstream RPC reply (`MAX_UPSTREAM_RPC_BODY_BYTES` = 8 MiB)
/// plus JSON envelope overhead so valid large replies (`ledger` expanded, `account_tx`) never
/// trigger `WriteBufferFull` and drop WebSocket subscriptions.
const WS_MAX_WRITE_BUFFER_BYTES: usize = 9 * 1024 * 1024;
const HTTP_GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const FETCH_CLOSED_TXS_CONCURRENCY: usize = 4;
const HOT_PREWARM_CONCURRENCY: usize = 4;
const MAX_PENDING_CLOSED_LEDGERS: usize = 64;

type PendingClosedLedgerEntry = (Arc<Vec<u8>>, Option<Option<Arc<ValidatedLedgerTxs>>>);
type PendingClosedLedgerQueue = (
    u32,
    std::collections::BTreeMap<u32, PendingClosedLedgerEntry>,
);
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

#[derive(Clone)]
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
    vpn_exit: vpn::VpnExitConfig,
}

impl std::fmt::Debug for CliConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CliConfig")
            .field("listen", &self.listen)
            .field("network", &self.network)
            .field("peers", &self.peers)
            .field("unl_url", &self.unl_url)
            .field("publisher_key", &self.publisher_key)
            .field("static_dir", &self.static_dir)
            .field("max_clients", &self.max_clients)
            .field("max_clients_per_ip", &self.max_clients_per_ip)
            .field("max_connects_per_min", &self.max_connects_per_min)
            .field("max_proofs_per_min", &self.max_proofs_per_min)
            .field("max_global_proofs_per_min", &self.max_global_proofs_per_min)
            .field("max_inflight_proofs", &self.max_inflight_proofs)
            .field("max_peers", &self.max_peers)
            .field("max_bandwidth_mbps", &self.max_bandwidth_mbps)
            .field("allowed_origins", &self.allowed_origins)
            .field("trust_cf_headers", &self.trust_cf_headers)
            .field(
                "edge_secret",
                &self.edge_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("allowlist_ips", &self.allowlist_ips)
            .field(
                "loadtest_key",
                &self.loadtest_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "tester_keys",
                &format!("<{} redacted>", self.tester_keys.len()),
            )
            .field("rpc_fallbacks", &self.rpc_fallbacks)
            .field("has_own_rpc_hub", &self.has_own_rpc_hub)
            .field("vpn_exit", &self.vpn_exit)
            .finish()
    }
}

fn parse_args() -> Result<CliConfig, String> {
    parse_args_from(std::env::args().skip(1))
}

fn parse_args_from<I, S>(iter: I) -> Result<CliConfig, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str> + Into<String>,
{
    let mut listen: SocketAddr = SocketAddr::from(([0, 0, 0, 0], 8080));
    let mut network = Network::Testnet;
    let mut peers: Vec<String> = Vec::new();
    let mut vpn_exit = vpn::VpnExitConfig::default();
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
            "--enable-vpn-exit" => {
                vpn_exit.enabled = true;
            }
            "--vpn-free-preview" => {
                vpn_exit.free_preview = true;
            }
            "--vpn-access-token" => {
                let raw = zeroize::Zeroizing::new(
                    args.next()
                        .ok_or("--vpn-access-token requires a secret token")?
                        .into(),
                );
                let trimmed = raw.trim();
                if trimmed.len() < 16 {
                    return Err("--vpn-access-token must be at least 16 chars".to_string());
                }
                vpn_exit.access_token_hash = Some(xrpl_crypto::secret_sha256(trimmed.as_bytes()));
            }
            "--vpn-region" => {
                vpn_exit.region = args
                    .next()
                    .ok_or("--vpn-region requires a region code")?
                    .as_ref()
                    .trim()
                    .to_owned();
            }
            "--vpn-endpoint" => {
                let v = args
                    .next()
                    .ok_or("--vpn-endpoint requires HOST:PORT")?
                    .as_ref()
                    .trim()
                    .to_owned();
                if !v.is_empty() {
                    vpn_exit.endpoint = Some(v);
                }
            }
            "--vpn-wg-pubkey" => {
                let v = args
                    .next()
                    .ok_or("--vpn-wg-pubkey requires a base64 WireGuard public key")?
                    .as_ref()
                    .trim()
                    .to_owned();
                if !vpn::is_valid_wg_pubkey_b64(&v) {
                    return Err(format!("invalid --vpn-wg-pubkey '{v}': expected canonical 44-char base64 non-low-order Curve25519 key"));
                }
                vpn_exit.wg_pubkey = Some(v);
            }
            "--vpn-wg-interface" => {
                let v = args
                    .next()
                    .ok_or("--vpn-wg-interface requires an interface name")?
                    .as_ref()
                    .trim()
                    .to_owned();
                if !vpn::is_valid_wg_interface(&v) {
                    return Err(format!("invalid --vpn-wg-interface '{v}': must be 1..=15 ASCII chars starting with alphanumeric"));
                }
                vpn_exit.wg_interface = v;
            }
            "--vpn-wg-bin" => {
                let v = args
                    .next()
                    .ok_or("--vpn-wg-bin requires an absolute path to wg")?
                    .as_ref()
                    .trim()
                    .to_owned();
                if !v.starts_with('/') {
                    return Err(format!("--vpn-wg-bin must be an absolute path (got '{v}')"));
                }
                vpn_exit.wg_bin = v;
            }
            "--vpn-wg-manage" => {
                vpn_exit.wg_manage = true;
            }
            "--vpn-xrpl-address" => {
                let v = args
                    .next()
                    .ok_or("--vpn-xrpl-address requires an XRPL r-address")?
                    .as_ref()
                    .trim()
                    .to_owned();
                if !v.is_empty() {
                    vpn_exit.xrpl_address = Some(v);
                }
            }
            "--vpn-price-drops-per-gb" => {
                let v = args
                    .next()
                    .ok_or("--vpn-price-drops-per-gb requires a number")?
                    .as_ref()
                    .to_owned();
                vpn_exit.price_drops_per_gb = v
                    .parse()
                    .map_err(|e| format!("invalid --vpn-price-drops-per-gb '{v}': {e}"))?;
            }
            "--vpn-dns" => {
                vpn_exit.dns = args
                    .next()
                    .ok_or("--vpn-dns requires an IP address")?
                    .as_ref()
                    .trim()
                    .to_owned();
            }
            "--vpn-no-pq-psk" => {
                vpn_exit.pq_psk = false;
            }
            "--vpn-multi-hop-entry" => {
                let v = args
                    .next()
                    .ok_or("--vpn-multi-hop-entry requires HOST:PORT")?
                    .as_ref()
                    .trim()
                    .to_owned();
                if !v.is_empty() {
                    vpn_exit.multi_hop_entry = Some(v);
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
        vpn_exit,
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
  --enable-vpn-exit                 [Experimental] Enable Challenger Shield dVPN exit control plane (dedicated exit hosts only)
  --vpn-region <REGION>             Advertised VPN exit region code (e.g. eu-ch, us-east, sg)
  --vpn-endpoint <HOST:PORT>        Advertised WireGuard UDP endpoint (e.g. vpn-ch.challenger.sh:51820)
  --vpn-wg-pubkey <BASE64>          Exit node WireGuard Curve25519 public key
  --vpn-wg-interface <IFACE>        WireGuard interface name (default: wg0)
  --vpn-wg-manage                   Provision/revoke peers directly via `wg set`
  --vpn-xrpl-address <R_ADDR>       Exit node XRPL payout address for Payment Channels
  --vpn-price-drops-per-gb <DROPS>  Price per GB in drops (default: 10000 = 0.01 XRP)
  --vpn-dns <IP>                    Tunnel DNS server (default: 10.66.0.1 ad/malware sinkhole)
  --vpn-multi-hop-entry <HOST:PORT> Optional 2-hop entry relay endpoint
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VerifiedFeeSettings {
    fee_base: u64,
    #[allow(dead_code)]
    fee_ref: u64,
    reserve_base: u64,
    reserve_inc: u64,
}

impl Default for VerifiedFeeSettings {
    fn default() -> Self {
        Self {
            fee_base: 10,
            fee_ref: 10,
            reserve_base: 1_000_000,
            reserve_inc: 200_000,
        }
    }
}

fn st_amount_xrp_drops(amt: xrpl_codec::STAmount) -> Option<u64> {
    match amt {
        xrpl_codec::STAmount::Xrp {
            drops,
            negative: false,
        } => Some(drops),
        _ => None,
    }
}

fn parse_fee_settings_sle(sle: &xrpl_codec::STObject) -> VerifiedFeeSettings {
    let mut out = VerifiedFeeSettings::default();
    if let Some(d) = sle
        .get_amount(&xrpl_codec::sf::BASE_FEE_DROPS)
        .and_then(st_amount_xrp_drops)
    {
        if d > 0 {
            out.fee_base = d;
        }
    } else if let Some(v) = sle.get_u64(&xrpl_codec::sf::BASE_FEE) {
        if v > 0 {
            out.fee_base = v;
        }
    }
    if let Some(v) = sle.get_u32(&xrpl_codec::sf::REFERENCE_FEE_UNITS) {
        if v > 0 {
            out.fee_ref = u64::from(v);
        }
    }
    if let Some(d) = sle
        .get_amount(&xrpl_codec::sf::RESERVE_BASE_DROPS)
        .and_then(st_amount_xrp_drops)
    {
        out.reserve_base = d;
    } else if let Some(v) = sle.get_u32(&xrpl_codec::sf::RESERVE_BASE) {
        out.reserve_base = u64::from(v);
    }
    if let Some(d) = sle
        .get_amount(&xrpl_codec::sf::RESERVE_INCREMENT_DROPS)
        .and_then(st_amount_xrp_drops)
    {
        out.reserve_inc = d;
    } else if let Some(v) = sle.get_u32(&xrpl_codec::sf::RESERVE_INCREMENT) {
        out.reserve_inc = u64::from(v);
    }
    out
}

#[derive(Clone)]
struct ValidatedTxBroadcastItem {
    /// Pre-serialized API v1 `transaction` stream event shared across all subscribers.
    event_v1: Arc<str>,
    /// Pre-serialized API v2 `transaction` stream event shared across all subscribers.
    event_v2: Arc<str>,
    /// All XRPL classic r-addresses affected by this transaction (tx fields + AffectedNodes).
    affected_accounts: HashSet<String>,
}

impl ValidatedTxBroadcastItem {
    fn event_for_api_version(&self, api_version: u32) -> &Arc<str> {
        if api_version >= 2 {
            &self.event_v2
        } else {
            &self.event_v1
        }
    }
}

#[derive(Clone)]
struct ValidatedLedgerTxs {
    #[allow(dead_code)]
    ledger_index: u32,
    #[allow(dead_code)]
    ledger_hash: String,
    #[allow(dead_code)]
    close_time_iso: String,
    txs: Vec<ValidatedTxBroadcastItem>,
}

#[derive(Clone)]
enum BroadcastItem {
    Text {
        text: Arc<String>,
        skip_in_compact: bool,
    },
    HeaderOrManifest(Arc<Vec<u8>>),
    /// Emitted only after a ledger header has cryptographically reached 80% UNL quorum.
    QuorumLedgerClosed {
        frame: Arc<Vec<u8>>,
        txn_count: u64,
    },
    /// Validated transactions from a newly closed quorum ledger for WS `transactions` / `accounts` streams.
    ValidatedLedgerTxs(Arc<ValidatedLedgerTxs>),
    Validation {
        bytes: Arc<Vec<u8>>,
        surplus: bool,
    },
    Proposal(Arc<Vec<u8>>),
}

fn ripple_epoch_to_iso(ripple_secs: u32) -> String {
    const RIPPLE_EPOCH_OFFSET: u64 = 946_684_800;
    let secs = u64::from(ripple_secs) + RIPPLE_EPOCH_OFFSET;
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn collect_affected_accounts_from_json(
    val: &serde_json::Value,
    skip_memos: bool,
    out: &mut HashSet<String>,
) {
    match val {
        serde_json::Value::String(s) => {
            if s.starts_with('r')
                && (25..=35).contains(&s.len())
                && xrpl_crypto::AccountId::from_base58(s).is_ok()
            {
                out.insert(s.clone());
            }
        }
        serde_json::Value::Array(arr) => {
            for elem in arr {
                collect_affected_accounts_from_json(elem, skip_memos, out);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if skip_memos && k == "Memos" {
                    continue;
                }
                collect_affected_accounts_from_json(v, skip_memos, out);
            }
        }
        _ => {}
    }
}

/// Synthesizes `meta.delivered_amount` on succeeded `Payment`/`CheckCash`/`AccountDelete`
/// transactions matching `rippled`'s `DeliveredAmount.cpp` rules.
fn inject_ws_delivered_amount(
    tx_j: &serde_json::Value,
    meta_j: &mut serde_json::Value,
    ledger_seq: u32,
    close_time: u32,
) {
    if meta_j.get("delivered_amount").is_some() {
        return;
    }
    let tx_type = tx_j.get("TransactionType").and_then(|v| v.as_str());
    if !matches!(tx_type, Some("Payment" | "CheckCash" | "AccountDelete")) {
        return;
    }
    if meta_j.get("TransactionResult").and_then(|v| v.as_str()) != Some("tesSUCCESS") {
        return;
    }
    let delivered = if let Some(da) = meta_j.get("DeliveredAmount").cloned() {
        da
    } else {
        let amt = tx_j
            .get("Amount")
            .or_else(|| tx_j.get("DeliverMax"))
            .cloned();
        if let Some(a) = amt.filter(|_| ledger_seq >= 4_594_095 || close_time > 446_000_000) {
            a
        } else {
            serde_json::Value::String("unavailable".to_owned())
        }
    };
    if let Some(m) = meta_j.as_object_mut() {
        m.insert("delivered_amount".to_owned(), delivered);
    }
}

fn format_ctid(ledger_seq: u32, tx_index: u32, network_id: u32) -> Option<String> {
    if ledger_seq > 0x0FFF_FFFF || tx_index > 0xFFFF || network_id > 0xFFFF {
        return None;
    }
    let val: u64 = 0xC000_0000_0000_0000
        | (u64::from(ledger_seq) << 32)
        | (u64::from(tx_index) << 16)
        | u64::from(network_id);
    Some(format!("{val:016X}"))
}

fn ter_engine_result_message(ter: &str) -> String {
    let msg = match ter {
        "tesSUCCESS" => "The transaction was applied. Only final in a validated ledger.",
        "tecCLAIM" => "Fee claimed. Sequence used. No action.",
        "tecPATH_PARTIAL" => "Path could not send full amount.",
        "tecUNFUNDED_ADD" => "DEPRECATED.",
        "tecUNFUNDED_OFFER" => "Insufficient balance to fund created offer.",
        "tecUNFUNDED_PAYMENT" => "Insufficient XRP balance to send.",
        "tecFAILED_PROCESSING" => "Failed to correctly process transaction.",
        "tecDIR_FULL" => "Can not add entry to full directory.",
        "tecINSUF_RESERVE_LINE" => "Insufficient reserve to add trust line.",
        "tecINSUF_RESERVE_OFFER" => "Insufficient reserve to create offer.",
        "tecNO_DST" => "Destination does not exist. Send XRP to create it.",
        "tecNO_DST_INSUF_XRP" => "Destination does not exist. Too little XRP sent to create it.",
        "tecNO_LINE_INSUF_RESERVE" => "No such line. Too little reserve to create it.",
        "tecNO_LINE_REDUNDANT" => "Can't set non-existent line to default.",
        "tecPATH_DRY" => "Path could not send partial amount.",
        "tecUNFUNDED" => "Not enough XRP to satisfy the reserve requirement.",
        "tecNO_ALTERNATIVE_KEY" => {
            "The operation would remove the ability to sign transactions with the account."
        }
        "tecNO_REGULAR_KEY" => "Regular key is not set.",
        "tecOWNERS" => "Non-zero owner count.",
        "tecNO_ISSUER" => "Issuer account does not exist.",
        "tecNO_AUTH" => "Not authorized to hold asset.",
        "tecNO_LINE" => "No such line.",
        "tecINSUFF_FEE" => "Insufficient balance to pay fee.",
        "tecFROZEN" => "Asset is frozen.",
        "tecNO_TARGET" => "Target account does not exist.",
        "tecNO_PERMISSION" => "No permission to perform requested operation.",
        "tecNO_ENTRY" => "No matching entry found.",
        "tecINSUFFICIENT_RESERVE" => "Insufficient reserve to complete requested operation.",
        "tecNEED_MASTER_KEY" => "The operation requires the use of the Master Key.",
        "tecDST_TAG_NEEDED" => "A destination tag is required.",
        "tecINTERNAL" => "An internal error has occurred during processing.",
        "tecOVERSIZE" => "Object exceeded serialization limits.",
        "tecCRYPTOCONDITION_ERROR" => {
            "Malformed, invalid, or mismatched conditional or fulfillment."
        }
        "tecINVARIANT_FAILED" => "One or more invariants for the transaction were not satisfied.",
        "tecEXPIRED" => "Expiration time is passed.",
        "tecDUPLICATE" => "Ledger object already exists.",
        "tecKILLED" => "No funds transferred and no offer created.",
        "tecHAS_OBLIGATIONS" => "The account cannot be deleted since it has obligations.",
        "tecTOO_SOON" => "It is too early to attempt the requested operation. Please wait.",
        "tecHOOK_REJECTED" => "Hook rejected.",
        "tecMAX_SEQUENCE_REACHED" => "The maximum sequence number was reached.",
        "tecNO_SUITABLE_NFTOKEN_PAGE" => "A suitable NFToken page could not be located.",
        "tecNFTOKEN_BUY_SELL_MISMATCH" => "The 'Buy' and 'Sell' NFToken offers are mismatched.",
        "tecNFTOKEN_OFFER_TYPE_MISMATCH" => "The type of NFToken offer is incorrect.",
        "tecCANT_ACCEPT_OWN_NFTOKEN_OFFER" => "An NFToken offer cannot be claimed by its owner.",
        "tecINSUFFICIENT_FUNDS" => "Not enough funds available to complete requested transaction.",
        "tecOBJECT_NOT_FOUND" => "A requested object could not be located.",
        "tecINSUFFICIENT_PAYMENT" => "The payment is not sufficient.",
        "tecUNFUNDED_AMM" => "Insufficient balance to fund AMM.",
        "tecAMM_BALANCE" => "AMM has invalid balance.",
        "tecAMM_FAILED" => "AMM transaction failed.",
        "tecAMM_INVALID_TOKENS" => "AMM invalid LP tokens.",
        "tecAMM_EMPTY" => "AMM is in empty state.",
        "tecAMM_NOT_EMPTY" => "AMM is not in empty state.",
        "tecAMM_ACCOUNT" => "This operation is not allowed on an AMM Account.",
        "tecINCOMPLETE" => "Some work was completed, but more submissions required to finish.",
        "tecXCHAIN_BAD_TRANSFER_ISSUE" => "Bad xchain transfer issue.",
        "tecXCHAIN_NO_CLAIM_ID" => "No such xchain claim id.",
        "tecXCHAIN_BAD_CLAIM_ID" => "Bad xchain claim id.",
        "tecXCHAIN_CLAIM_NO_QUORUM" => "Quorum was not reached on the xchain claim.",
        "tecXCHAIN_PROOF_UNKNOWN_KEY" => "Unknown key for the xchain proof.",
        "tecXCHAIN_CREATE_ACCOUNT_NONXRP_ISSUE" => {
            "Only XRP may be used for xchain create account."
        }
        "tecXCHAIN_WRONG_CHAIN" => "XChain Transaction was submitted to the wrong chain.",
        "tecXCHAIN_REWARD_MISMATCH" => {
            "The reward amount must match the reward specified in the xchain bridge."
        }
        "tecXCHAIN_NO_SIGNERS_LIST" => "The account did not have a signers list.",
        "tecXCHAIN_SENDING_ACCOUNT_MISMATCH" => {
            "The sending account did not match the expected sending account."
        }
        "tecXCHAIN_INSUFF_CREATE_AMOUNT" => "Insufficient amount to create an account.",
        "tecXCHAIN_ACCOUNT_CREATE_PAST" => "The account create count has already passed.",
        "tecXCHAIN_ACCOUNT_CREATE_TOO_MANY" => {
            "There are too many pending account create transactions to submit a new one."
        }
        "tecXCHAIN_PAYMENT_FAILED" => "Failed to transfer funds in a xchain transaction.",
        "tecXCHAIN_SELF_COMMIT" => "Account cannot commit funds to itself.",
        "tecXCHAIN_BAD_PUBLIC_KEY_ACCOUNT_PAIR" => {
            "Bad public key account pair in an xchain transaction."
        }
        "tecXCHAIN_CREATE_ACCOUNT_DISABLED" => "This bridge does not support account creation.",
        "tecEMPTY_DID" => "The DID object did not have a URI or DIDDocument field.",
        "tecINVALID_UPDATE_TIME" => "The Oracle object has invalid LastUpdateTime field.",
        "tecTOKEN_PAIR_NOT_FOUND" => "Token pair is not found in Oracle object.",
        "tecARRAY_EMPTY" => "Array is empty.",
        "tecARRAY_TOO_LARGE" => "Array is too large.",
        "tecLOCKED" => "Fund is locked.",
        "tecBAD_CREDENTIALS" => "Bad credentials.",
        "tecWRONG_ASSET" => "Wrong asset given.",
        "tecLIMIT_EXCEEDED" => "Limit exceeded.",
        "tecPSEUDO_ACCOUNT" => "This operation is not allowed against a pseudo-account.",
        "tecPRECISION_LOSS" => "The amounts used by the transaction cannot interact.",
        "tecNO_DELEGATE_PERMISSION" => {
            "Delegated account lacks permission to perform this transaction."
        }
        "tecBAD_PROOF" => "Proof cannot be verified",
        "tecNO_SPONSOR_PERMISSION" => "Sponsor has not authorized this transaction.",
        "tecOUT_OF_GAS" => "The WASM code ran out of gas during execution.",
        "tecBYTECODE_REJECTED" => "The custom WASM code that was run rejected your transaction.",
        _ => ter,
    };
    msg.to_owned()
}

fn parse_validated_ledger_txs(
    ledger_index: u32,
    ledger_hash: String,
    close_time: u32,
    network_id: u32,
    raw_txs: &[serde_json::Value],
) -> ValidatedLedgerTxs {
    let mut txs = Vec::with_capacity(raw_txs.len());
    for raw in raw_txs {
        let Some(raw_obj) = raw.as_object() else {
            continue;
        };
        let (mut tx_obj, mut meta_val) = if let Some(inner_tx) = raw_obj
            .get("tx")
            .or_else(|| raw_obj.get("tx_json"))
            .and_then(|v| v.as_object())
        {
            let mut m = inner_tx.clone();
            if !m.contains_key("hash") {
                if let Some(h) = raw_obj.get("hash").cloned() {
                    m.insert("hash".to_owned(), h);
                }
            }
            let meta = raw_obj
                .get("meta")
                .or_else(|| raw_obj.get("metaData"))
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            (m, meta)
        } else {
            let mut m = raw_obj.clone();
            let meta = m
                .remove("metaData")
                .or_else(|| m.remove("meta"))
                .unwrap_or_else(|| serde_json::json!({}));
            (m, meta)
        };

        if !tx_obj.contains_key("date") && close_time > 0 {
            tx_obj.insert("date".to_owned(), serde_json::json!(close_time));
        }

        let Some(engine_result) = meta_val
            .get("TransactionResult")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
        else {
            continue;
        };
        let Some(code_u8) = xrpl_codec::ter_name_to_code(&engine_result) else {
            continue;
        };
        let engine_result_code = i32::from(code_u8);
        let engine_result_message = ter_engine_result_message(&engine_result);
        let ctid = meta_val
            .get("TransactionIndex")
            .and_then(|v| v.as_u64())
            .and_then(|idx| u32::try_from(idx).ok())
            .and_then(|idx| format_ctid(ledger_index, idx, network_id))
            .or_else(|| {
                tx_obj
                    .get("ctid")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
            });

        let tx_v1 = serde_json::Value::Object(tx_obj.clone());
        inject_ws_delivered_amount(&tx_v1, &mut meta_val, ledger_index, close_time);

        let tx_hash = tx_obj
            .remove("hash")
            .and_then(|v| v.as_str().map(str::to_owned));
        let tx_v2 = serde_json::Value::Object(tx_obj);

        let mut affected_accounts = HashSet::new();
        collect_affected_accounts_from_json(&tx_v1, true, &mut affected_accounts);
        collect_affected_accounts_from_json(&meta_val, false, &mut affected_accounts);

        let close_time_iso_tx = ripple_epoch_to_iso(close_time);
        let event_v1: Arc<str> = serialize_tx_stream_event(
            ledger_index,
            &ledger_hash,
            &close_time_iso_tx,
            &engine_result,
            engine_result_code,
            &engine_result_message,
            &meta_val,
            &tx_v1,
            tx_hash.as_deref(),
            ctid.as_deref(),
            1,
        )
        .into();
        let event_v2: Arc<str> = serialize_tx_stream_event(
            ledger_index,
            &ledger_hash,
            &close_time_iso_tx,
            &engine_result,
            engine_result_code,
            &engine_result_message,
            &meta_val,
            &tx_v2,
            tx_hash.as_deref(),
            ctid.as_deref(),
            2,
        )
        .into();

        txs.push(ValidatedTxBroadcastItem {
            event_v1,
            event_v2,
            affected_accounts,
        });
    }
    ValidatedLedgerTxs {
        ledger_index,
        ledger_hash,
        close_time_iso: ripple_epoch_to_iso(close_time),
        txs,
    }
}

async fn fetch_closed_ledger_txs(
    state: &AppState,
    seq: u32,
    ledger_hash: &str,
    close_time: u32,
) -> Option<ValidatedLedgerTxs> {
    if state.config.rpc_fallbacks.is_empty() {
        return None;
    }
    let body = serde_json::json!({
        "method": "ledger",
        "params": [{
            "ledger_index": seq,
            "transactions": true,
            "expand": true
        }]
    });
    for attempt in 0..2 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        for url in &state.config.rpc_fallbacks {
            let Ok(Ok(resp)) = tokio::time::timeout(
                Duration::from_millis(1200),
                state.rpc_http.post(url).json(&body).send(),
            )
            .await
            else {
                continue;
            };
            if !resp.status().is_success() {
                continue;
            }
            let Ok(Some(val)) = tokio::time::timeout(
                Duration::from_millis(1200),
                rpc::read_bounded_rpc_json(resp, rpc::MAX_UPSTREAM_RPC_BODY_BYTES),
            )
            .await
            else {
                continue;
            };
            let Some(result) = val.get("result") else {
                continue;
            };
            if result.get("status").and_then(|s| s.as_str()) == Some("error") {
                continue;
            }
            if result.get("validated").and_then(|v| v.as_bool()) != Some(true) {
                continue;
            }
            let Some(ledger) = result.get("ledger") else {
                continue;
            };
            let result_hash = result.get("ledger_hash").and_then(|h| h.as_str());
            let inner_hash = ledger.get("ledger_hash").and_then(|h| h.as_str());
            if result_hash.is_none() && inner_hash.is_none() {
                continue;
            }
            if result_hash.is_some_and(|h| !h.eq_ignore_ascii_case(ledger_hash))
                || inner_hash.is_some_and(|h| !h.eq_ignore_ascii_case(ledger_hash))
            {
                continue;
            }
            let raw_txs = ledger
                .get("transactions")
                .and_then(|t| t.as_array())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            return Some(parse_validated_ledger_txs(
                seq,
                ledger_hash.to_owned(),
                close_time,
                state.config.network.network_id().unwrap_or(0),
                raw_txs,
            ));
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn serialize_tx_stream_event(
    ledger_index: u32,
    ledger_hash: &str,
    close_time_iso: &str,
    engine_result: &str,
    engine_result_code: i32,
    engine_result_message: &str,
    meta: &serde_json::Value,
    tx_body: &serde_json::Value,
    tx_hash: Option<&str>,
    ctid: Option<&str>,
    api_version: u32,
) -> String {
    let mut ev = if api_version >= 2 {
        let mut ev = serde_json::json!({
            "type": "transaction",
            "close_time_iso": close_time_iso,
            "engine_result": engine_result,
            "engine_result_code": engine_result_code,
            "engine_result_message": engine_result_message,
            "ledger_hash": ledger_hash,
            "ledger_index": ledger_index,
            "meta": meta,
            "status": "closed",
            "tx_json": tx_body,
            "validated": true,
        });
        if let (Some(obj), Some(h)) = (ev.as_object_mut(), tx_hash) {
            obj.insert("hash".to_owned(), serde_json::Value::String(h.to_owned()));
        }
        ev
    } else {
        serde_json::json!({
            "type": "transaction",
            "close_time_iso": close_time_iso,
            "engine_result": engine_result,
            "engine_result_code": engine_result_code,
            "engine_result_message": engine_result_message,
            "ledger_hash": ledger_hash,
            "ledger_index": ledger_index,
            "meta": meta,
            "status": "closed",
            "transaction": tx_body,
            "validated": true,
        })
    };
    if let (Some(obj), Some(c)) = (ev.as_object_mut(), ctid) {
        obj.insert("ctid".to_owned(), serde_json::Value::String(c.to_owned()));
    }
    ev.to_string()
}

#[cfg(test)]
fn build_tx_stream_event(
    _batch: &ValidatedLedgerTxs,
    item: &ValidatedTxBroadcastItem,
    api_version: u32,
) -> serde_json::Value {
    serde_json::from_str(item.event_for_api_version(api_version)).expect("valid pre-serialized tx")
}

fn build_ledger_closed_event(
    ledger_index: u32,
    ledger_hash_upper: String,
    ledger_time: u32,
    fees: VerifiedFeeSettings,
    txn_count: u64,
    network_id: u32,
    validated_ledgers: String,
) -> serde_json::Value {
    serde_json::json!({
        "type": "ledgerClosed",
        "ledger_index": ledger_index,
        "ledger_hash": ledger_hash_upper,
        "ledger_time": ledger_time,
        "fee_base": fees.fee_base,
        "network_id": network_id,
        "reserve_base": fees.reserve_base,
        "reserve_inc": fees.reserve_inc,
        "txn_count": txn_count,
        "validated_ledgers": validated_ledgers,
    })
}

fn pack_binary_frame(tag: u8, payload: &[u8]) -> Arc<Vec<u8>> {
    let mut buf = Vec::with_capacity(1 + payload.len());
    buf.push(tag);
    buf.extend_from_slice(payload);
    Arc::new(buf)
}

/// Fixed-size O(1) sliding-window counter per IP/48 (~32 bytes, zero per-request allocation).
#[derive(Clone, Copy)]
struct RateLimitBucket {
    window_start: Instant,
    prev_count: u32,
    curr_count: u32,
    last_seq: u64,
}

impl RateLimitBucket {
    fn is_expired(&self, now: Instant, window: Duration) -> bool {
        now.saturating_duration_since(self.window_start) >= window.saturating_mul(2)
            || (self.prev_count == 0 && self.curr_count == 0)
    }

    fn advance(&mut self, now: Instant, window: Duration) {
        let elapsed = now.saturating_duration_since(self.window_start);
        if elapsed >= window.saturating_mul(2) {
            self.window_start = now;
            self.prev_count = 0;
            self.curr_count = 0;
        } else if elapsed >= window {
            self.window_start = self.window_start.checked_add(window).unwrap_or(now);
            self.prev_count = self.curr_count;
            self.curr_count = 0;
        }
    }

    fn effective_count(&self, now: Instant, window: Duration) -> f64 {
        let win_secs = window.as_secs_f64();
        if win_secs <= 0.0 {
            return self.curr_count as f64;
        }
        let elapsed = now
            .saturating_duration_since(self.window_start)
            .as_secs_f64();
        let prev_weight = (1.0 - (elapsed / win_secs)).clamp(0.0, 1.0);
        (self.prev_count as f64) * prev_weight + (self.curr_count as f64)
    }
}

/// Bounded `O(1)` amortized sliding-window per-IP/48 rate limiter with LRU eviction at 16,384 keys.
struct RateLimitMap {
    buckets: HashMap<IpAddr, RateLimitBucket>,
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
            .retain(|(k, s)| self.buckets.get(k).is_some_and(|b| b.last_seq == *s));
    }

    fn evict_lru_one(&mut self) -> bool {
        while let Some((candidate, cand_seq)) = self.lru.pop_front() {
            if self
                .buckets
                .get(&candidate)
                .is_some_and(|b| b.last_seq == cand_seq)
            {
                self.buckets.remove(&candidate);
                return true;
            }
        }
        false
    }

    fn check_at(&mut self, raw_ip: IpAddr, max: usize, window: Duration, now: Instant) -> bool {
        if max == 0 {
            return false;
        }
        let ip = normalize_client_ip(raw_ip);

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
                    .is_some_and(|b| b.last_seq == cand_seq);
                if !is_live_head {
                    self.lru.pop_front();
                    continue;
                }
                probes += 1;
                let remove_it = self
                    .buckets
                    .get(&candidate)
                    .is_none_or(|b| b.is_expired(now, window));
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
                self.buckets.retain(|_, b| !b.is_expired(now, window));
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
            self.buckets.retain(|_, b| !b.is_expired(now, window));
            self.compact_lru();
        }

        if self.lru.len() > MAX_RATE_LIMIT_IPS * 4 {
            self.compact_lru();
        }

        self.seq = self.seq.wrapping_add(1);
        let touch_seq = self.seq;
        let bucket = self.buckets.entry(ip).or_insert(RateLimitBucket {
            window_start: now,
            prev_count: 0,
            curr_count: 0,
            last_seq: touch_seq,
        });
        bucket.last_seq = touch_seq;
        self.lru.push_back((ip, touch_seq));

        bucket.advance(now, window);
        if bucket.effective_count(now, window) >= max as f64 {
            return false;
        }
        bucket.curr_count = bucket.curr_count.saturating_add(1);
        true
    }
}

const PROOF_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
const WS_GLOBAL_OUTBOUND_MAX_BYTES: usize = 128 * 1024 * 1024;
const WS_GLOBAL_STREAM_MAX_BYTES: usize = 64 * 1024 * 1024;
const WS_CONN_STREAM_MAX_BYTES: usize = 1024 * 1024;
const WS_STREAM_SEM_WAIT: Duration = Duration::from_millis(250);
const WS_CONN_OUTBOUND_MAX_BYTES: usize = 16 * 1024 * 1024;
const WS_STREAM_CHUNK_MAX_ITEMS: usize = 32;
const WS_STREAM_CHUNK_MAX_BYTES: usize = 256 * 1024;

fn proof_response_bytes(resp: &TMProofPathResponse) -> usize {
    let header_len = resp.ledger_header.as_ref().map_or(0, Vec::len);
    let path_len: usize = resp.path.iter().map(Vec::len).sum();
    header_len
        .saturating_add(path_len)
        .saturating_add(
            resp.path
                .len()
                .saturating_mul(std::mem::size_of::<Vec<u8>>()),
        )
        .saturating_add(160)
}

/// Byte-budgeted FIFO proof cache with incremental eviction (never wipes all entries under a write lock).
struct ProofCache {
    entries: HashMap<ProofKey, (Instant, TMProofPathResponse, usize, u64)>,
    order: VecDeque<(ProofKey, u64)>,
    total_bytes: usize,
    max_bytes: usize,
    max_entries: usize,
    seq: u64,
}

impl ProofCache {
    fn new() -> Self {
        Self::with_limits(PROOF_CACHE_MAX_BYTES, PROOF_CACHE_CAPACITY)
    }

    fn with_limits(max_bytes: usize, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            total_bytes: 0,
            max_bytes,
            max_entries,
            seq: 0,
        }
    }

    fn get(&self, key: &ProofKey) -> Option<TMProofPathResponse> {
        let (ts, resp, _, _) = self.entries.get(key)?;
        if ts.elapsed() <= PROOF_CACHE_TTL {
            Some(resp.clone())
        } else {
            None
        }
    }

    fn insert(&mut self, key: ProofKey, resp: TMProofPathResponse) {
        let bytes = proof_response_bytes(&resp);
        if bytes > self.max_bytes {
            return;
        }
        if let Some((_, _, old_bytes, _)) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(old_bytes);
        }
        self.seq = self.seq.wrapping_add(1);
        let gen = self.seq;
        self.entries.insert(key, (Instant::now(), resp, bytes, gen));
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        self.order.push_back((key, gen));

        while self.total_bytes > self.max_bytes || self.entries.len() > self.max_entries {
            let Some((cand_key, cand_gen)) = self.order.pop_front() else {
                break;
            };
            let is_live = self
                .entries
                .get(&cand_key)
                .is_some_and(|(_, _, _, g)| *g == cand_gen);
            if is_live {
                if let Some((_, _, evicted_bytes, _)) = self.entries.remove(&cand_key) {
                    self.total_bytes = self.total_bytes.saturating_sub(evicted_bytes);
                }
            }
        }
        if self.order.len() > self.max_entries.saturating_mul(2).max(1024) {
            self.order
                .retain(|(k, g)| self.entries.get(k).is_some_and(|(_, _, _, cur)| cur == g));
        }
    }

    #[cfg(test)]
    fn total_bytes(&self) -> usize {
        self.total_bytes
    }
}

struct TcpPerIpGuard {
    map: Arc<std::sync::Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for TcpPerIpGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            if let Some(cnt) = guard.get_mut(&self.ip) {
                if *cnt <= 1 {
                    guard.remove(&self.ip);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }
}

fn try_acquire_tcp_per_ip_permit(
    map: &Arc<std::sync::Mutex<HashMap<IpAddr, usize>>>,
    remote_ip: IpAddr,
    max_per_ip: usize,
) -> Option<TcpPerIpGuard> {
    let ip = normalize_client_ip(remote_ip);
    let mut guard = map.lock().ok()?;
    let entry = guard.entry(ip).or_insert(0);
    if *entry >= max_per_ip {
        return None;
    }
    *entry += 1;
    Some(TcpPerIpGuard {
        map: Arc::clone(map),
        ip,
    })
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

#[derive(Debug, Clone)]
pub(crate) struct CookieProofEntry {
    pub(crate) proof_key: ProofKey,
    pub(crate) generation: u64,
    pub(crate) queried_peers: HashMap<PeerId, Instant>,
    pub(crate) timed_out_peers: HashSet<PeerId>,
    pub(crate) fallback_pending: bool,
    pub(crate) last_error_resp: Option<TMProofPathResponse>,
    pub(crate) unverified_resp: Option<TMProofPathResponse>,
}

struct AppState {
    config: CliConfig,
    overlay: OverlayHandle,
    broadcast_tx: broadcast::Sender<BroadcastItem>,
    pending_proofs:
        std::sync::Mutex<HashMap<ProofKey, (u64, Vec<oneshot::Sender<TMProofPathResponse>>)>>,
    cookie_to_proof: std::sync::Mutex<HashMap<u32, CookieProofEntry>>,
    peer_model: std::sync::Mutex<PeerDecisionModel>,
    next_cookie: AtomicU64,
    cookie_secret: u32,
    proof_cache: RwLock<ProofCache>,
    proof_neg_cache: RwLock<HashMap<ProofKey, (Instant, String)>>,
    hot_state_keys: std::sync::Mutex<HashMap<String, (Instant, u32)>>,
    fetch_closed_txs_sem: Arc<Semaphore>,
    hot_prewarm_sem: Arc<Semaphore>,
    pending_closed_ledgers: std::sync::Mutex<PendingClosedLedgerQueue>,
    hot_hub_rpcs: std::sync::Mutex<HashMap<String, (Instant, u32, String, serde_json::Value)>>,
    recent_tx_hashes: Mutex<HashMap<Hash256, Instant>>,
    banned_ips: Mutex<HashMap<IpAddr, Instant>>,
    proof_rr: AtomicUsize,
    discovered_peers: Mutex<VecDeque<SocketAddr>>,
    cached_unl: RwLock<Option<axum::body::Bytes>>,
    cached_health: RwLock<Option<(Instant, axum::body::Bytes)>>,
    edge_verifier: RwLock<LightVerifier>,
    verified_fee_cache: std::sync::Mutex<Option<(u32, VerifiedFeeSettings)>>,
    live_fee_cache: RwLock<Option<(Instant, Option<serde_json::Value>)>>,
    live_fee_refresh_lock: Mutex<()>,
    recent_headers: RwLock<VecDeque<CachedHeader>>,
    recent_validations: RwLock<VecDeque<CachedValidation>>,
    latest_ledger_seq: AtomicU64,
    active_clients: AtomicUsize,
    compact_clients: AtomicUsize,
    mesh_clients: AtomicUsize,
    rpc_stream_subscribers: AtomicUsize,
    active_path_find_subs: std::sync::Mutex<HashMap<IpAddr, usize>>,
    active_path_find_total: AtomicUsize,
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
    hub_read_cache: RwLock<rpc::HubReadCache>,
    hub_read_inflight: std::sync::Mutex<
        HashMap<
            String,
            (
                u64,
                Vec<oneshot::Sender<Result<(RpcBackend, Arc<String>), ()>>>,
            ),
        >,
    >,
    hub_inflight_gen: AtomicU64,
    ws_outbound_byte_sem: Arc<Semaphore>,
    ws_stream_byte_sem: Arc<Semaphore>,
    cheap_rpc_cache: std::sync::RwLock<Option<(u32, Instant, CheapRpcSnapshot)>>,
    inflight_per_ip: std::sync::Mutex<HashMap<IpAddr, usize>>,
    rpc_http: reqwest::Client,
    lakehouse: Option<lakehouse::LakehouseReader>,
    vpn_exit: vpn::VpnExitState,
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

const MAX_WS_PATH_FIND_PER_IP: usize = 2;
const MAX_WS_PATH_FIND_GLOBAL: usize = 16;

impl AppState {
    fn try_acquire_path_find_sub(&self, ip: IpAddr) -> bool {
        let mut map = self
            .active_path_find_subs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let total = self.active_path_find_total.load(Ordering::Relaxed);
        let per_ip = map.get(&ip).copied().unwrap_or(0);
        if total >= MAX_WS_PATH_FIND_GLOBAL || per_ip >= MAX_WS_PATH_FIND_PER_IP {
            return false;
        }
        *map.entry(ip).or_insert(0) += 1;
        self.active_path_find_total.fetch_add(1, Ordering::Relaxed);
        true
    }

    fn release_path_find_sub(&self, ip: IpAddr) {
        let mut map = self
            .active_path_find_subs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(cnt) = map.get_mut(&ip) {
            if *cnt <= 1 {
                map.remove(&ip);
            } else {
                *cnt -= 1;
            }
            self.active_path_find_total.fetch_sub(1, Ordering::Relaxed);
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

fn insert_ban_bounded(
    bans: &mut HashMap<IpAddr, Instant>,
    ip: IpAddr,
    now: Instant,
    duration: Duration,
) {
    let new_until = now + duration;
    if bans.len() >= MAX_RATE_LIMIT_IPS && !bans.contains_key(&ip) {
        bans.retain(|_, &mut until| until > now);
        while bans.len() >= MAX_RATE_LIMIT_IPS {
            let Some(earliest_ip) = bans.iter().min_by_key(|(_, &until)| until).map(|(&k, _)| k)
            else {
                break;
            };
            bans.remove(&earliest_ip);
        }
    }
    bans.entry(ip)
        .and_modify(|until| *until = (*until).max(new_until))
        .or_insert(new_until);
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
            tracing::warn!(%err, "openssl rand_bytes failed for proof cookie; falling back to OsRng");
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut rnd_bytes);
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
        insert_ban_bounded(&mut guard, ip, Instant::now(), duration);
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

    async fn is_tx_recently_relayed(&self, hash: Hash256) -> bool {
        let guard = self.recent_tx_hashes.lock().await;
        let now = Instant::now();
        let ttl = Duration::from_secs(60);
        guard
            .get(&hash)
            .is_some_and(|ts| now.duration_since(*ts) < ttl)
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
            if guard.iter().any(|(h, _, _)| *h == hash)
                || (guard.len() >= RECENT_HEADERS_CAPACITY
                    && guard
                        .front()
                        .is_some_and(|(_, front_seq, _)| seq < *front_seq))
            {
                false
            } else {
                // Keep `recent_headers` sorted in ascending `ledger_seq` order so out-of-order
                // late headers never regress `back()` / RPC tip state.
                let insert_pos = guard.partition_point(|(_, s, _)| *s <= seq);
                guard.insert(insert_pos, (hash, seq, Arc::clone(&frame)));
                while guard.len() > RECENT_HEADERS_CAPACITY {
                    guard.pop_front();
                }
                true
            }
        };
        if is_new {
            let decoded_hdr = frame
                .get(1..119)
                .and_then(|raw| xrpl_light_core::decode_header_bytes(raw).ok());
            let empty_tx_tree = decoded_hdr
                .as_ref()
                .is_some_and(|hdr| hdr.tx_hash == [0u8; 32]);
            let has_stream_subs = self.rpc_stream_subscribers.load(Ordering::Relaxed) > 0;
            // Reserve a sequence slot in ascending order so a fast empty ledger N+1 never
            // overtakes a non-empty ledger N still fetching its closed transactions.
            let queued = self.reserve_closed_ledger_slot(seq, Arc::clone(&frame));
            if queued {
                if !has_stream_subs || empty_tx_tree || self.config.rpc_fallbacks.is_empty() {
                    self.complete_and_drain_closed_ledger(seq, None);
                } else {
                    let st_stream = Arc::clone(self);
                    let ledger_hash_upper = hex::encode_upper(hash.as_bytes());
                    let close_time = decoded_hdr.map(|hdr| hdr.close_time).unwrap_or(0);
                    tokio::spawn(async move {
                        let fetched = tokio::time::timeout(Duration::from_secs(3), async {
                            let _permit = Arc::clone(&st_stream.fetch_closed_txs_sem)
                                .acquire_owned()
                                .await
                                .ok()?;
                            fetch_closed_ledger_txs(&st_stream, seq, &ledger_hash_upper, close_time)
                                .await
                                .map(Arc::new)
                        })
                        .await
                        .ok()
                        .flatten();
                        st_stream.complete_and_drain_closed_ledger(seq, fetched);
                    });
                }
            }
        }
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
                ranked.sort_by_key(|&(_, count)| std::cmp::Reverse(count));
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
                    ranked.sort_by_key(|&(count, _, _)| std::cmp::Reverse(count));
                    for (_, cmd, req) in ranked.into_iter().take(16) {
                        hub_rpcs_to_warm.push((cmd, req));
                    }
                }
            }
            tokio::spawn(async move {
                // Use dedicated internal pre-warm IP (not 127.0.0.1) so pre-warming never
                // saturates local loopback clients' per-IP inflight proof cap, prioritize
                // FeeSettings first, bound concurrency with `hot_prewarm_sem`, and cancel
                // superseded ledger pre-warms under rapid 350ms Alphanet closes.
                let prewarm_ip = IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2));
                for (i, k) in keys_to_warm.into_iter().enumerate() {
                    let is_fee = k == FEE_SETTINGS_KEYLET_HEX;
                    if st.latest_ledger_seq.load(Ordering::Relaxed) > u64::from(seq) {
                        break;
                    }
                    let Ok(Ok(permit)) = tokio::time::timeout(
                        Duration::from_secs(2),
                        Arc::clone(&st.hot_prewarm_sem).acquire_owned(),
                    )
                    .await
                    else {
                        break;
                    };
                    let st2 = Arc::clone(&st);
                    let lh2 = lh_hex.clone();
                    let raw_hdr_for_fee = if is_fee {
                        Some(Arc::clone(&frame))
                    } else {
                        None
                    };
                    tokio::spawn(async move {
                        let _permit = permit;
                        if st2.latest_ledger_seq.load(Ordering::Relaxed) > u64::from(seq) {
                            return;
                        }
                        let pr = handle_proof_request(
                            &st2,
                            prewarm_ip,
                            format!("prewarm-{i}"),
                            lh2,
                            k,
                            "state".to_owned(),
                        )
                        .await;
                        if is_fee {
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
                                    if let Ok(key_arr) = <[u8; 32]>::try_from(key_bytes.as_slice())
                                    {
                                        let hdr_slice =
                                            raw_hdr_for_fee.as_deref().and_then(|f| f.get(1..119));
                                        let ev = st2.edge_verifier.read().await;
                                        if let Ok(verified) = ev.verify_state_proof_bytes(
                                            hash.as_bytes(),
                                            hdr_slice,
                                            &key_arr,
                                            &path,
                                        ) {
                                            if let Some(sle) = verified.entry {
                                                let parsed = parse_fee_settings_sle(&sle);
                                                if let Ok(mut g) = st2.verified_fee_cache.lock() {
                                                    if g.is_none_or(|(prev_seq, _)| seq >= prev_seq)
                                                    {
                                                        *g = Some((seq, parsed));
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    });
                }
                for (cmd, req) in hub_rpcs_to_warm {
                    if st.latest_ledger_seq.load(Ordering::Relaxed) > u64::from(seq) {
                        break;
                    }
                    let Ok(permit) = Arc::clone(&st.hot_prewarm_sem).acquire_owned().await else {
                        break;
                    };
                    let st2 = Arc::clone(&st);
                    tokio::spawn(async move {
                        let _permit = permit;
                        if st2.latest_ledger_seq.load(Ordering::Relaxed) > u64::from(seq) {
                            return;
                        }
                        let _ = proxy_rippled_rpc(&st2, &cmd, &req, &serde_json::Value::Null).await;
                    });
                }
            });
        }
    }

    fn emit_closed_ledger_locked(
        &self,
        frame: Arc<Vec<u8>>,
        vlt_opt: Option<Arc<ValidatedLedgerTxs>>,
    ) {
        let txn_count = vlt_opt.as_ref().map_or(0, |v| v.txs.len() as u64);
        let _ = self
            .broadcast_tx
            .send(BroadcastItem::QuorumLedgerClosed { frame, txn_count });
        if let Some(vlt) = vlt_opt {
            if !vlt.txs.is_empty() {
                let _ = self
                    .broadcast_tx
                    .send(BroadcastItem::ValidatedLedgerTxs(vlt));
            }
        }
    }

    fn drain_ready_closed_ledgers_locked(&self, state: &mut PendingClosedLedgerQueue) {
        let (last_emitted, q) = state;
        while let Some((&first_seq, (_, ready_opt))) = q.iter().next() {
            if ready_opt.is_some() {
                if let Some((frame, Some(vlt_opt))) = q.remove(&first_seq) {
                    if first_seq > *last_emitted {
                        *last_emitted = first_seq;
                        self.emit_closed_ledger_locked(frame, vlt_opt);
                    }
                }
            } else {
                break;
            }
        }
    }

    fn reserve_closed_ledger_slot(&self, seq: u32, frame: Arc<Vec<u8>>) -> bool {
        let mut guard = self
            .pending_closed_ledgers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if seq <= guard.0 || guard.1.contains_key(&seq) {
            return false;
        }
        guard.1.insert(seq, (frame, None));
        while guard.1.len() > MAX_PENDING_CLOSED_LEDGERS {
            let Some(&oldest_seq) = guard.1.keys().next() else {
                break;
            };
            if let Some((old_frame, old_ready)) = guard.1.remove(&oldest_seq) {
                if oldest_seq > guard.0 {
                    guard.0 = oldest_seq;
                    self.emit_closed_ledger_locked(old_frame, old_ready.flatten());
                }
                self.drain_ready_closed_ledgers_locked(&mut guard);
            }
        }
        true
    }

    fn complete_and_drain_closed_ledger(&self, seq: u32, fetched: Option<Arc<ValidatedLedgerTxs>>) {
        let mut guard = self
            .pending_closed_ledgers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if seq <= guard.0 {
            return;
        }
        if let Some((_, ready_opt)) = guard.1.get_mut(&seq) {
            *ready_opt = Some(fetched);
            self.drain_ready_closed_ledgers_locked(&mut guard);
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
        guard.get(key)
    }

    async fn put_cached_proof(&self, key: ProofKey, resp: TMProofPathResponse) {
        let mut guard = self.proof_cache.write().await;
        guard.insert(key, resp);
    }

    async fn add_discovered_peer(&self, addr: SocketAddr) {
        if !is_public_ip(addr.ip()) || addr.port() == 0 {
            return;
        }
        let canonical_ip = addr.ip().to_canonical();
        let subnet = peer_subnet_key(canonical_ip);
        let mut guard = self.discovered_peers.lock().await;
        // Fail closed when queue is full so a flooding peer cannot flush existing peers.
        if guard.len() >= DISCOVERED_PEERS_CAPACITY {
            return;
        }
        let mut same_subnet = 0usize;
        for existing in guard.iter() {
            let ex_ip = existing.ip().to_canonical();
            if ex_ip == canonical_ip {
                return;
            }
            if peer_subnet_key(ex_ip) == subnet {
                same_subnet += 1;
                if same_subnet >= 2 {
                    return;
                }
            }
        }
        guard.push_back(addr);
    }
}

fn peer_subnet_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            IpAddr::V4(std::net::Ipv4Addr::new(o[0], o[1], o[2], 0))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0))
        }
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
            // Fail closed under flood instead of clearing the cooldown map.
            return false;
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
    // Fail closed at the peer edge until the first signed UNL document is verified.
    overlay.set_trusted_signers(Some(HashSet::new()));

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
        proof_cache: RwLock::new(ProofCache::new()),
        proof_neg_cache: RwLock::new(HashMap::new()),
        hot_state_keys: std::sync::Mutex::new(HashMap::new()),
        fetch_closed_txs_sem: Arc::new(Semaphore::new(FETCH_CLOSED_TXS_CONCURRENCY)),
        hot_prewarm_sem: Arc::new(Semaphore::new(HOT_PREWARM_CONCURRENCY)),
        pending_closed_ledgers: std::sync::Mutex::new((0, std::collections::BTreeMap::new())),
        hot_hub_rpcs: std::sync::Mutex::new(HashMap::new()),
        recent_tx_hashes: Mutex::new(HashMap::new()),
        banned_ips: Mutex::new(HashMap::new()),
        proof_rr: AtomicUsize::new(0),
        discovered_peers: Mutex::new(VecDeque::with_capacity(DISCOVERED_PEERS_CAPACITY)),
        cached_unl: RwLock::new(None),
        cached_health: RwLock::new(None),
        edge_verifier: RwLock::new(edge_verifier),
        verified_fee_cache: std::sync::Mutex::new(None),
        live_fee_cache: RwLock::new(None),
        live_fee_refresh_lock: Mutex::new(()),
        recent_headers: RwLock::new(VecDeque::with_capacity(RECENT_HEADERS_CAPACITY)),
        recent_validations: RwLock::new(VecDeque::with_capacity(RECENT_VALIDATIONS_CAPACITY)),
        latest_ledger_seq: AtomicU64::new(0),
        active_clients: AtomicUsize::new(0),
        compact_clients: AtomicUsize::new(0),
        mesh_clients: AtomicUsize::new(0),
        rpc_stream_subscribers: AtomicUsize::new(0),
        active_path_find_subs: std::sync::Mutex::new(HashMap::new()),
        active_path_find_total: AtomicUsize::new(0),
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
        hub_read_cache: RwLock::new(rpc::HubReadCache::new()),
        hub_read_inflight: std::sync::Mutex::new(HashMap::new()),
        hub_inflight_gen: AtomicU64::new(1),
        ws_outbound_byte_sem: Arc::new(Semaphore::new(WS_GLOBAL_OUTBOUND_MAX_BYTES)),
        ws_stream_byte_sem: Arc::new(Semaphore::new(WS_GLOBAL_STREAM_MAX_BYTES)),
        cheap_rpc_cache: std::sync::RwLock::new(None),
        inflight_per_ip: std::sync::Mutex::new(HashMap::new()),
        rpc_http: reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .pool_max_idle_per_host(224)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest rpc client"),
        lakehouse: lakehouse::LakehouseReader::from_env(
            reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .pool_max_idle_per_host(32)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("reqwest lakehouse client"),
        ),
        vpn_exit: vpn::VpnExitState::new(config.vpn_exit.clone()),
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
                                let fw = lh.prewarm_recent_footers(tip, 300).await;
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
                        hydrated = apply_fetched_unl(&st, body, now_re).await;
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

    // Background VPN expired-session reaper (only runs when --enable-vpn-exit is enabled).
    // Authoritatively removes expired WireGuard peers via `wg set ... remove` before releasing IPs.
    if state.vpn_exit.config.enabled {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                let (removed, failed) = st.vpn_exit.reap_expired().await;
                if removed > 0 || failed > 0 {
                    info!(
                        removed,
                        failed, "reaped expired Challenger Shield dVPN sessions"
                    );
                }
            }
        });
    }

    let app = Router::new()
        .route("/", get(static_handler).post(http_rpc_handler))
        .route("/ws", get(ws_handler))
        .route("/rpc", get(ws_rpc_handler).post(http_rpc_handler))
        .route("/health", get(health_handler))
        .route("/ready", get(health_handler))
        .route("/metrics", get(metrics_handler))
        .route("/unl", get(unl_handler))
        .route("/vpn/info", get(vpn_info_handler))
        .route(
            "/vpn/session",
            post(vpn_create_session_handler)
                .options(vpn_cors_preflight)
                .layer(axum::extract::DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/vpn/session/:id",
            delete(vpn_revoke_session_handler).options(vpn_cors_preflight),
        )
        .fallback(get(static_handler))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .with_state(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .expect("failed to bind HTTP/WS listener");
    info!(addr = %config.listen, "relay listening");

    let tcp_conn_sem = Arc::new(Semaphore::new(
        config.max_clients.saturating_mul(2).max(256),
    ));
    let tcp_per_ip_counts: Arc<std::sync::Mutex<HashMap<IpAddr, usize>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
    let tcp_max_per_ip = config.max_clients_per_ip.saturating_mul(2).max(16);

    loop {
        let (tcp_stream, remote_addr) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                warn!(error = %e, "tcp accept error");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let tcp_ip_guard = if !is_trusted_proxy_ip(remote_addr.ip()) {
            let Some(g) =
                try_acquire_tcp_per_ip_permit(&tcp_per_ip_counts, remote_addr.ip(), tcp_max_per_ip)
            else {
                state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                drop(tcp_stream);
                continue;
            };
            Some(g)
        } else {
            None
        };
        let Ok(permit) = Arc::clone(&tcp_conn_sem).try_acquire_owned() else {
            state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
            drop(tcp_stream);
            continue;
        };
        let _ = tcp_stream.set_nodelay(true);
        let app_clone = app.clone();
        tokio::spawn(async move {
            let _tcp_permit = permit;
            let _tcp_ip_guard = tcp_ip_guard;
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
            tokio::pin!(conn);
            let upgrade_deadline = async move {
                upgrade_started.notified().await;
                tokio::time::sleep(HTTP_UPGRADE_TIMEOUT).await;
            };
            let conn_deadline = tokio::time::sleep(HTTP_CONN_TIMEOUT);

            tokio::select! {
                _ = &mut conn => {}
                _ = upgrade_deadline => {
                    debug!(%remote_addr, "HTTP/WS upgrade handshake timed out after 10s");
                }
                _ = conn_deadline => {
                    // Gracefully close keep-alive connection so any in-flight request finishes
                    // cleanly within a bounded drain period instead of aborting mid-response.
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(HTTP_GRACEFUL_DRAIN_TIMEOUT, &mut conn).await;
                    debug!(%remote_addr, "HTTP/1.1 connection drained after 30s lifetime");
                }
            }
        });
    }
}

// `Response` is axum's standard error return type for middleware/guards.
#[allow(clippy::result_large_err)]
fn vpn_cors_origin_for_mutation(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<String>, Response> {
    let Some(origin_hdr) = headers.get(header::ORIGIN) else {
        // Non-browser clients (CLI, native app) send no Origin header.
        return Ok(None);
    };
    let origin = origin_hdr
        .to_str()
        .unwrap_or("")
        .trim()
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if origin.is_empty() {
        return Err(vpn_json_response(
            StatusCode::FORBIDDEN,
            None,
            "{\"code\":\"ORIGIN_FORBIDDEN\",\"error\":\"invalid Origin header\"}".to_string(),
        ));
    }
    // Check relay's configured --allowed-origin allowlist (or same-host match).
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let same_host = !host.is_empty()
        && (origin == format!("https://{host}") || origin == format!("http://{host}"));
    let allowlisted = state
        .config
        .allowed_origins
        .iter()
        .any(|allowed| allowed == &origin);
    if same_host || allowlisted {
        Ok(Some(origin))
    } else {
        Err(vpn_json_response(
            StatusCode::FORBIDDEN,
            None,
            "{\"code\":\"ORIGIN_FORBIDDEN\",\"error\":\"browser Origin not in relay --allowed-origin allowlist\"}".to_string(),
        ))
    }
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = raw.split_once(char::is_whitespace)?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let tok = token.trim();
        (!tok.is_empty()).then_some(tok)
    } else {
        None
    }
}

fn vpn_json_response(status: StatusCode, cors_origin: Option<&str>, body: String) -> Response {
    let mut b = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::VARY, "Origin");
    if let Some(origin) = cors_origin {
        b = b
            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin)
            .header(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                "GET, POST, DELETE, OPTIONS",
            )
            .header(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                "Content-Type, Authorization",
            );
    }
    b.body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn vpn_cors_preflight(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    match vpn_cors_origin_for_mutation(&state, &headers) {
        Ok(origin) => vpn_json_response(StatusCode::NO_CONTENT, origin.as_deref(), String::new()),
        Err(resp) => resp,
    }
}

async fn vpn_info_handler(State(state): State<Arc<AppState>>) -> Response {
    let seq = state.latest_ledger_seq.load(Ordering::Relaxed);
    let info = state.vpn_exit.info(seq);
    match serde_json::to_string(&info) {
        Ok(body) => vpn_json_response(StatusCode::OK, Some("*"), body),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn vpn_create_session_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<vpn::CreateSessionRequest>,
) -> Response {
    let cors_origin = match vpn_cors_origin_for_mutation(&state, &headers) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    let (client_ip, _) = extract_client_ip_with_edge(
        &headers,
        addr.ip(),
        state.config.trust_cf_headers,
        state.config.edge_secret.as_deref(),
    );
    let bearer = extract_bearer_token(&headers);
    match state.vpn_exit.create_session(client_ip, bearer, req).await {
        Ok(resp) => match serde_json::to_string(&resp) {
            Ok(body) => vpn_json_response(StatusCode::OK, cors_origin.as_deref(), body),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        },
        Err((code, err_code, msg)) => {
            let status = StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST);
            let body = serde_json::to_string(&vpn::VpnErrorResponse {
                code: err_code,
                error: msg,
            })
            .unwrap_or_else(|_| "{\"code\":\"VPN_ERROR\",\"error\":\"vpn error\"}".to_string());
            vpn_json_response(status, cors_origin.as_deref(), body)
        }
    }
}

async fn vpn_revoke_session_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let cors_origin = match vpn_cors_origin_for_mutation(&state, &headers) {
        Ok(o) => o,
        Err(resp) => return resp,
    };
    if !state.vpn_exit.config.enabled {
        let body = serde_json::to_string(&vpn::VpnErrorResponse {
            code: "VPN_DISABLED",
            error: "VPN exit mode is disabled on this node".to_string(),
        })
        .unwrap_or_default();
        return vpn_json_response(StatusCode::NOT_FOUND, cors_origin.as_deref(), body);
    }
    let (client_ip, _) = extract_client_ip_with_edge(
        &headers,
        addr.ip(),
        state.config.trust_cf_headers,
        state.config.edge_secret.as_deref(),
    );
    let bearer = extract_bearer_token(&headers);
    match state.vpn_exit.revoke_session(client_ip, &id, bearer).await {
        Ok(true) => vpn_json_response(
            StatusCode::OK,
            cors_origin.as_deref(),
            "{\"revoked\":true}".to_string(),
        ),
        Ok(false) => vpn_json_response(
            StatusCode::NOT_FOUND,
            cors_origin.as_deref(),
            "{\"revoked\":false}".to_string(),
        ),
        Err((code, err_code, msg)) => {
            let status = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let body = serde_json::to_string(&vpn::VpnErrorResponse {
                code: err_code,
                error: msg,
            })
            .unwrap_or_default();
            vpn_json_response(status, cors_origin.as_deref(), body)
        }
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
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let Some(first) = origins.next() else {
        return true;
    };
    if origins.next().is_some() {
        // Reject ambiguous duplicate Origin headers (fail-closed).
        return false;
    }
    let Ok(origin) = first.to_str() else {
        // Non-UTF8 Origin header is present; fail closed rather than treating as absent.
        return false;
    };
    let norm = origin.trim().trim_end_matches('/').to_ascii_lowercase();
    !norm.is_empty() && allowed.iter().any(|a| a == &norm)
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
            [(header::RETRY_AFTER, "120")],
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
            [(header::RETRY_AFTER, "120")],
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
                [(header::RETRY_AFTER, "120")],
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

fn ct_eq_hmac_key() -> &'static [u8; 32] {
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let mut k = [0u8; 32];
        if openssl::rand::rand_bytes(&mut k).is_err() {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            k[..16].copy_from_slice(&nanos.to_le_bytes());
            let pid = std::process::id().to_le_bytes();
            for chunk in k[16..].as_chunks_mut::<4>().0 {
                chunk.copy_from_slice(&pid);
            }
        }
        k
    })
}

/// Constant-time byte-slice equality using HMAC-SHA256 with a per-boot random key
/// so neither content nor length leaks via timing.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let key = ct_eq_hmac_key();
    let mut mac_a = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac_a.update(a);
    let tag_a = mac_a.finalize();

    let mut mac_b = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac_b.update(b);
    let tag_b = mac_b.finalize();

    // `digest::CtOutput::eq` performs constant-time comparison via `subtle::ConstantTimeEq`.
    tag_a == tag_b
}

/// Returns true if `ip` falls in RFC 2544 benchmark space (`198.18.0.0/15`), which this relay
/// reserves exclusively for internal synthetic buckets (`LOADTEST_SYNTHETIC_IP` and
/// `tester_synthetic_ip`). Forwarding headers MUST NEVER be allowed to supply these addresses.
fn is_synthetic_rfc2544_ip(ip: IpAddr) -> bool {
    match normalize_client_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] == 18 || o[1] == 19)
        }
        IpAddr::V6(_) => false,
    }
}

fn parse_forwarded_client_ip(headers: &HeaderMap, header_name: &str) -> Option<IpAddr> {
    let ip = headers
        .get(header_name)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())?;
    if is_synthetic_rfc2544_ip(ip) {
        return None;
    }
    Some(normalize_client_ip(ip))
}

/// Extracts the normalized client IP, trusting `X-Challenger-Client-IP` / `X-Challenger-Client-Hash`
/// (or `CF-Connecting-IP`) when the request carries a valid shared `X-Challenger-Edge-Key` from our
/// Cloudflare Worker. `X-Challenger-Client-Hash` is ONLY honored when authenticated via `edge_secret`.
/// RFC 2544 synthetic benchmark IPs (`198.18.0.0/15`) are always rejected from forwarding headers.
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
                    if let Some(ip) = parse_forwarded_client_ip(headers, hdr) {
                        return (ip, true);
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
            if let Some(ip) = parse_forwarded_client_ip(headers, "cf-connecting-ip") {
                return (ip, false);
            }
        }
        return (normalize_client_ip(peer_ip), false);
    }
    (extract_client_ip(headers, peer_ip, trust_cf_headers), false)
}

/// Parses an anonymous 16-hex-char `X-Challenger-Client-Hash` from the Edge Worker into a
/// synthetic RFC 3849 documentation IPv6 bucket (`2001:db8:c4a1:0::/64 + 64-bit hash`).
/// Only honored when authenticated via `CHALLENGER_EDGE_SECRET`.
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

/// Extracts the normalized client IP, reading `CF-Connecting-IP` ONLY when `--trust-cf-headers`
/// is enabled AND the peer socket is loopback, RFC1918/Docker bridge, or Tailscale CGNAT/ULA.
/// Unauthenticated `X-Challenger-Client-Hash` is never trusted here; it requires `edge_secret`
/// authentication via `extract_client_ip_with_edge`. RFC 2544 (`198.18.0.0/15`) forwarding IPs
/// are rejected and fall back to `peer_ip`.
fn extract_client_ip(headers: &HeaderMap, peer_ip: IpAddr, trust_cf_headers: bool) -> IpAddr {
    if trust_cf_headers && is_trusted_proxy_ip(peer_ip) {
        if let Some(ip) = parse_forwarded_client_ip(headers, "cf-connecting-ip") {
            return ip;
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

struct QueuedWsReply {
    payload: String,
    _conn_bytes: Option<tokio::sync::OwnedSemaphorePermit>,
    _global_bytes: Option<tokio::sync::OwnedSemaphorePermit>,
}

fn try_acquire_ws_outbound_budget(
    conn_sem: &Arc<Semaphore>,
    global_sem: &Arc<Semaphore>,
    bytes: usize,
) -> Option<(
    tokio::sync::OwnedSemaphorePermit,
    tokio::sync::OwnedSemaphorePermit,
)> {
    let permits = u32::try_from(bytes.max(1)).ok()?;
    let conn_p = Arc::clone(conn_sem).try_acquire_many_owned(permits).ok()?;
    let global_p = Arc::clone(global_sem)
        .try_acquire_many_owned(permits)
        .ok()?;
    Some((conn_p, global_p))
}

enum WsStreamBudgetOutcome {
    Acquired(
        tokio::sync::OwnedSemaphorePermit,
        tokio::sync::OwnedSemaphorePermit,
    ),
    ConnCapExceeded,
    GlobalBusy,
}

async fn acquire_ws_stream_budget(
    conn_sem: &Arc<Semaphore>,
    global_sem: &Arc<Semaphore>,
    bytes: usize,
) -> WsStreamBudgetOutcome {
    if bytes > WS_CONN_STREAM_MAX_BYTES {
        return WsStreamBudgetOutcome::ConnCapExceeded;
    }
    let Ok(permits) = u32::try_from(bytes.max(1)) else {
        return WsStreamBudgetOutcome::ConnCapExceeded;
    };
    let Ok(Ok(conn_p)) = tokio::time::timeout(
        WS_STREAM_SEM_WAIT,
        Arc::clone(conn_sem).acquire_many_owned(permits),
    )
    .await
    else {
        return WsStreamBudgetOutcome::ConnCapExceeded;
    };
    let Ok(Ok(global_p)) = tokio::time::timeout(
        WS_STREAM_SEM_WAIT,
        Arc::clone(global_sem).acquire_many_owned(permits),
    )
    .await
    else {
        return WsStreamBudgetOutcome::GlobalBusy;
    };
    WsStreamBudgetOutcome::Acquired(conn_p, global_p)
}

fn ws_slowdown_reply(id: &serde_json::Value, msg: &str) -> QueuedWsReply {
    QueuedWsReply {
        payload: serde_json::json!({
            "id": id,
            "status": "error",
            "error": "slowDown",
            "error_message": msg,
        })
        .to_string(),
        _conn_bytes: None,
        _global_bytes: None,
    }
}

fn json_value_approx_bytes(v: &serde_json::Value) -> usize {
    match v {
        serde_json::Value::Null => 4,
        serde_json::Value::Bool(b) => {
            if *b {
                4
            } else {
                5
            }
        }
        serde_json::Value::Number(_) => 16,
        serde_json::Value::String(s) => s.len().saturating_add(2),
        serde_json::Value::Array(arr) => arr.iter().fold(2usize, |acc, item| {
            acc.saturating_add(json_value_approx_bytes(item))
                .saturating_add(1)
        }),
        serde_json::Value::Object(map) => map.iter().fold(2usize, |acc, (k, val)| {
            acc.saturating_add(k.len())
                .saturating_add(4)
                .saturating_add(json_value_approx_bytes(val))
        }),
    }
}

async fn ws_send_batch_timeout(
    state: &AppState,
    ws_tx: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    batch: Vec<QueuedWsReply>,
) -> bool {
    let total_bytes: usize = batch.iter().map(|r| r.payload.len()).sum();
    if total_bytes > 0 {
        state.consume_bandwidth(total_bytes).await;
    }
    let fut = async {
        for item in batch {
            ws_tx.feed(Message::Text(item.payload)).await?;
        }
        ws_tx.flush().await
    };
    matches!(
        tokio::time::timeout(WS_WRITE_TIMEOUT, fut).await,
        Ok(Ok(()))
    )
}

async fn ws_send_stream_chunk_timeout(
    state: &AppState,
    ws_tx: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    chunk: &[Arc<str>],
) -> bool {
    let total_bytes: usize = chunk.iter().map(|s| s.len()).sum();
    if total_bytes > 0 {
        state.consume_bandwidth(total_bytes).await;
    }
    let fut = async {
        for text in chunk {
            ws_tx.feed(Message::Text(text.as_ref().to_owned())).await?;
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
    struct StreamSubGuard {
        state: Arc<AppState>,
        registered: bool,
    }
    impl StreamSubGuard {
        fn set_active(&mut self, active: bool) {
            if active != self.registered {
                self.registered = active;
                if active {
                    self.state
                        .rpc_stream_subscribers
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.state
                        .rpc_stream_subscribers
                        .fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
    }
    impl Drop for StreamSubGuard {
        fn drop(&mut self) {
            if self.registered {
                self.state
                    .rpc_stream_subscribers
                    .fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    #[derive(Default)]
    struct PathFindSubState {
        generation: u64,
        params: Option<serde_json::Value>,
        slot_held: bool,
    }
    struct PathFindSubGuard {
        state: Arc<AppState>,
        ip: IpAddr,
        inner: Arc<std::sync::Mutex<PathFindSubState>>,
    }
    impl PathFindSubGuard {
        fn begin_create(&self) -> Option<u64> {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !st.slot_held {
                if !self.state.try_acquire_path_find_sub(self.ip) {
                    return None;
                }
                st.slot_held = true;
            }
            st.generation = st.generation.wrapping_add(1);
            st.params = None;
            Some(st.generation)
        }
        fn close(&self) -> bool {
            let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let had_active = st.params.take().is_some() || st.slot_held;
            if had_active {
                st.generation = st.generation.wrapping_add(1);
                if st.slot_held {
                    st.slot_held = false;
                    self.state.release_path_find_sub(self.ip);
                }
            }
            had_active
        }
        fn active_snapshot(&self) -> Option<(u64, serde_json::Value)> {
            let st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            st.params.clone().map(|p| (st.generation, p))
        }
    }
    impl Drop for PathFindSubGuard {
        fn drop(&mut self) {
            self.close();
        }
    }

    let active = slot.active;
    let (mut ws_tx, mut ws_rx) = socket.split();
    let mut rx = state.broadcast_tx.subscribe();
    let mut rpc_mode = start_in_rpc_mode;
    let mut rpc_sub_ledger = false;
    let mut rpc_sub_ledger_seen = false;
    let mut rpc_sub_transactions = false;
    let mut rpc_sub_transactions_proposed = false;
    let mut rpc_sub_accounts: HashSet<String> = HashSet::new();
    let mut rpc_sub_accounts_proposed: HashSet<String> = HashSet::new();
    let mut rpc_api_version: u32 = 1;
    let path_find_busy_gen = Arc::new(AtomicU64::new(0));
    let mut stream_sub_guard = StreamSubGuard {
        state: Arc::clone(&state),
        registered: false,
    };
    let path_find_sub_guard = PathFindSubGuard {
        state: Arc::clone(&state),
        ip,
        inner: Arc::new(std::sync::Mutex::new(PathFindSubState::default())),
    };
    let mut last_rpc_seq: u32 = 0;
    let mut seen_ledger_hashes: VecDeque<[u8; 32]> = VecDeque::with_capacity(32);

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
    let (direct_tx, mut direct_rx) =
        tokio::sync::mpsc::channel::<QueuedWsReply>(if is_allowlisted {
            2048
        } else if is_tester {
            512
        } else {
            128
        });
    let conn_outbound_bytes = Arc::new(Semaphore::new(if is_allowlisted {
        WS_CONN_OUTBOUND_MAX_BYTES * 4
    } else if is_tester {
        WS_CONN_OUTBOUND_MAX_BYTES * 2
    } else {
        WS_CONN_OUTBOUND_MAX_BYTES
    }));
    let conn_stream_bytes = Arc::new(Semaphore::new(WS_CONN_STREAM_MAX_BYTES));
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
                            if rpc_sub_ledger_seen
                                && bytes.len() >= 119
                                && bytes[0] == BIN_TAG_LEDGER_HEADER
                            {
                                let raw = &bytes[1..119];
                                if let Ok(hdr) = xrpl_light_core::decode_header_bytes(raw) {
                                    if hdr.ledger_seq > last_rpc_seq
                                        && !seen_ledger_hashes.contains(&hdr.hash)
                                    {
                                        if seen_ledger_hashes.len() >= 32 {
                                            seen_ledger_hashes.pop_front();
                                        }
                                        seen_ledger_hashes.push_back(hdr.hash);
                                        let ev = serde_json::json!({
                                            "type": "ledgerSeen",
                                            "validated": false,
                                            "ledger_index": hdr.ledger_seq,
                                            "ledger_hash": hex::encode_upper(hdr.hash),
                                            "parent_hash": hex::encode_upper(hdr.parent_hash),
                                            "ledger_time": hdr.close_time,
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
                    Ok(BroadcastItem::QuorumLedgerClosed {
                        frame: bytes,
                        txn_count,
                    }) => {
                        let active_pf_snapshot = path_find_sub_guard.active_snapshot();
                        if !rpc_mode || (!rpc_sub_ledger && active_pf_snapshot.is_none()) {
                            continue;
                        }
                        if bytes.len() >= 119 && bytes[0] == BIN_TAG_LEDGER_HEADER {
                            let raw = &bytes[1..119];
                            let seq = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
                            if seq > last_rpc_seq {
                                last_rpc_seq = seq;
                                if rpc_sub_ledger {
                                    if let Ok(hdr) = xrpl_light_core::decode_header_bytes(raw) {
                                        if !seen_ledger_hashes.contains(&hdr.hash) {
                                            if seen_ledger_hashes.len() >= 32 {
                                                seen_ledger_hashes.pop_front();
                                            }
                                            seen_ledger_hashes.push_back(hdr.hash);
                                        }
                                        let fees = state
                                            .verified_fee_cache
                                            .lock()
                                            .ok()
                                            .and_then(|g| g.map(|(_, f)| f))
                                            .unwrap_or_default();
                                        let ev = build_ledger_closed_event(
                                            hdr.ledger_seq,
                                            hex::encode_upper(hdr.hash),
                                            hdr.close_time,
                                            fees,
                                            txn_count,
                                            state.config.network.network_id().unwrap_or(0),
                                            rpc::format_complete_ledgers(&state, hdr.ledger_seq),
                                        );
                                        if !ws_send_timeout(&state, &mut ws_tx, Message::Text(ev.to_string())).await {
                                            break;
                                        }
                                    }
                                }
                                if let Some((pf_gen, pf_params)) = active_pf_snapshot {
                                    // Enforce IP ban, RPC rate limit, and per-connection inflight
                                    // budget on every ledger-close path_find update so idle WS
                                    // subscriptions cannot unthrottledly exhaust `heavy_hub_sem`.
                                    if !state.is_ip_banned(ip).await
                                        && state.check_rpc_rate_limit(ip).await
                                    {
                                        if let Ok(conn_permit) =
                                            Arc::clone(&conn_inflight).try_acquire_owned()
                                        {
                                            // Only one background update may be in flight for this
                                            // generation (`pf_gen`); an older stale generation does
                                            // not block or clear a newer generation.
                                            let prev_busy = path_find_busy_gen.load(Ordering::Acquire);
                                            if prev_busy != pf_gen
                                                && path_find_busy_gen
                                                    .compare_exchange(
                                                        prev_busy,
                                                        pf_gen,
                                                        Ordering::AcqRel,
                                                        Ordering::Relaxed,
                                                    )
                                                    .is_ok()
                                            {
                                                let st = Arc::clone(&state);
                                                let reply_tx = direct_tx.clone();
                                                let mut closed_rx = ws_closed_rx.clone();
                                                let busy_gen = Arc::clone(&path_find_busy_gen);
                                                let pf_inner = Arc::clone(&path_find_sub_guard.inner);
                                                tokio::spawn(async move {
                                                    struct ResetBusyGen {
                                                        busy: Arc<AtomicU64>,
                                                        my_gen: u64,
                                                    }
                                                    impl Drop for ResetBusyGen {
                                                        fn drop(&mut self) {
                                                            let _ = self.busy.compare_exchange(
                                                                self.my_gen,
                                                                0,
                                                                Ordering::AcqRel,
                                                                Ordering::Relaxed,
                                                            );
                                                        }
                                                    }
                                                    let _conn_permit = conn_permit;
                                                    let _guard = ResetBusyGen {
                                                        busy: busy_gen,
                                                        my_gen: pf_gen,
                                                    };
                                                    if reply_tx.is_closed() {
                                                        return;
                                                    }
                                                    let push_opt = tokio::select! {
                                                        biased;
                                                        _ = closed_rx.changed() => return,
                                                        out = rpc::run_ws_path_find_update(&st, &pf_params) => out,
                                                    };
                                                    // Check generation before emitting so `close` or
                                                    // a replacement `create` immediately invalidates
                                                    // any in-flight background update.
                                                    let still_current = pf_inner
                                                        .lock()
                                                        .map(|g| {
                                                            g.generation == pf_gen
                                                                && g.params.is_some()
                                                        })
                                                        .unwrap_or(false);
                                                    if still_current {
                                                        if let Some(ev) = push_opt {
                                                            if !reply_tx.is_closed() {
                                                                let _ = reply_tx.try_send(
                                                                    QueuedWsReply {
                                                                        payload: ev.to_string(),
                                                                        _conn_bytes: None,
                                                                        _global_bytes: None,
                                                                    },
                                                                );
                                                            }
                                                        }
                                                    }
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Ok(BroadcastItem::ValidatedLedgerTxs(batch)) => {
                        if !rpc_mode
                            || (!rpc_sub_transactions
                                && !rpc_sub_transactions_proposed
                                && rpc_sub_accounts.is_empty()
                                && rpc_sub_accounts_proposed.is_empty())
                        {
                            continue;
                        }
                        let sub_all_tx = rpc_sub_transactions || rpc_sub_transactions_proposed;
                        let mut chunk: Vec<Arc<str>> = Vec::with_capacity(WS_STREAM_CHUNK_MAX_ITEMS);
                        let mut chunk_bytes: usize = 0;
                        let mut stream_failed = false;
                        for item in &batch.txs {
                            let matched = sub_all_tx
                                || item.affected_accounts.iter().any(|a| {
                                    rpc_sub_accounts.contains(a)
                                        || rpc_sub_accounts_proposed.contains(a)
                                });
                            if !matched {
                                continue;
                            }
                            let pre = item.event_for_api_version(rpc_api_version);
                            if !chunk.is_empty()
                                && (chunk.len() >= WS_STREAM_CHUNK_MAX_ITEMS
                                    || chunk_bytes.saturating_add(pre.len())
                                        > WS_STREAM_CHUNK_MAX_BYTES)
                            {
                                match acquire_ws_stream_budget(
                                    &conn_stream_bytes,
                                    &state.ws_stream_byte_sem,
                                    chunk_bytes,
                                )
                                .await
                                {
                                    WsStreamBudgetOutcome::Acquired(_conn_guard, _global_guard) => {
                                        if !ws_send_stream_chunk_timeout(&state, &mut ws_tx, &chunk)
                                            .await
                                        {
                                            stream_failed = true;
                                            break;
                                        }
                                    }
                                    WsStreamBudgetOutcome::ConnCapExceeded => {
                                        state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                                        stream_failed = true;
                                        break;
                                    }
                                    WsStreamBudgetOutcome::GlobalBusy => {
                                        state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                                        chunk.clear();
                                        chunk_bytes = 0;
                                        break;
                                    }
                                }
                                chunk.clear();
                                chunk_bytes = 0;
                            }
                            chunk_bytes = chunk_bytes.saturating_add(pre.len());
                            chunk.push(Arc::clone(pre));
                        }
                        if stream_failed {
                            break;
                        }
                        if !chunk.is_empty() {
                            match acquire_ws_stream_budget(
                                &conn_stream_bytes,
                                &state.ws_stream_byte_sem,
                                chunk_bytes,
                            )
                            .await
                            {
                                WsStreamBudgetOutcome::Acquired(_conn_guard, _global_guard) => {
                                    if !ws_send_stream_chunk_timeout(&state, &mut ws_tx, &chunk)
                                        .await
                                    {
                                        break;
                                    }
                                }
                                WsStreamBudgetOutcome::ConnCapExceeded => {
                                    state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                                    break;
                                }
                                WsStreamBudgetOutcome::GlobalBusy => {
                                    state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                                }
                            }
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
                                let conn_bytes_sem = Arc::clone(&conn_outbound_bytes);
                                let req_id = id.clone();
                                tokio::spawn(async move {
                                    let _conn_permit = conn_permit;
                                    let res = handle_proof_request(&st, ip, id, ledger_hash, key, map_type).await;
                                    if let Ok(j) = serde_json::to_string(&res) {
                                        if let Some((cb, gb)) = try_acquire_ws_outbound_budget(
                                            &conn_bytes_sem,
                                            &st.ws_outbound_byte_sem,
                                            j.len(),
                                        ) {
                                            let _ = reply_tx
                                                .send(QueuedWsReply {
                                                    payload: j,
                                                    _conn_bytes: Some(cb),
                                                    _global_bytes: Some(gb),
                                                })
                                                .await;
                                        } else {
                                            st.rate_limited_requests
                                                .fetch_add(1, Ordering::Relaxed);
                                            let _ = reply_tx
                                                .send(ws_slowdown_reply(
                                                    &serde_json::Value::String(req_id),
                                                    "outbound reply buffer full; read responses faster",
                                                ))
                                                .await;
                                        }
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
                                        let _ = reply_tx
                                            .send(QueuedWsReply {
                                                payload: j,
                                                _conn_bytes: None,
                                                _global_bytes: None,
                                            })
                                            .await;
                                    }
                                });
                            }
                            Err(e) => {
                                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                                    if val.get("command").and_then(|c| c.as_str()).is_some() {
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
                                        rpc_mode = true;
                                        let cmd = val.get("command").and_then(|c| c.as_str()).unwrap_or("");
                                        if cmd == "subscribe" {
                                            if val.get("api_version").is_some() {
                                                rpc_api_version = rpc::parse_api_version(&val);
                                            }
                                            if let Some(arr) = val.get("streams").and_then(|s| s.as_array()) {
                                                for stream in arr.iter().filter_map(|x| x.as_str()) {
                                                    match stream {
                                                        "ledger" => rpc_sub_ledger = true,
                                                        "ledger_seen" => rpc_sub_ledger_seen = true,
                                                        "transactions" => {
                                                            rpc_sub_transactions = true;
                                                        }
                                                        "transactions_proposed" => {
                                                            rpc_sub_transactions_proposed = true;
                                                        }
                                                        _ => {}
                                                    }
                                                }
                                            }
                                            if let Some(arr) = val.get("accounts").and_then(|a| a.as_array()) {
                                                for acct in arr
                                                    .iter()
                                                    .filter_map(|x| x.as_str())
                                                    .filter(|s| {
                                                        s.len() <= 40
                                                            && xrpl_crypto::AccountId::from_base58(s)
                                                                .is_ok()
                                                    })
                                                {
                                                    if rpc_sub_accounts.len() >= MAX_WS_SUB_ACCOUNTS {
                                                        break;
                                                    }
                                                    rpc_sub_accounts.insert(acct.to_owned());
                                                }
                                            }
                                            if let Some(arr) = val.get("accounts_proposed").and_then(|a| a.as_array()) {
                                                for acct in arr
                                                    .iter()
                                                    .filter_map(|x| x.as_str())
                                                    .filter(|s| {
                                                        s.len() <= 40
                                                            && xrpl_crypto::AccountId::from_base58(s)
                                                                .is_ok()
                                                    })
                                                {
                                                    if rpc_sub_accounts_proposed.len() >= MAX_WS_SUB_ACCOUNTS {
                                                        break;
                                                    }
                                                    rpc_sub_accounts_proposed.insert(acct.to_owned());
                                                }
                                            }
                                            stream_sub_guard.set_active(
                                                rpc_sub_ledger
                                                    || rpc_sub_transactions
                                                    || rpc_sub_transactions_proposed
                                                    || !rpc_sub_accounts.is_empty()
                                                    || !rpc_sub_accounts_proposed.is_empty(),
                                            );
                                            debug!(
                                                %ip,
                                                ledger = rpc_sub_ledger,
                                                transactions = rpc_sub_transactions,
                                                transactions_proposed = rpc_sub_transactions_proposed,
                                                accounts = rpc_sub_accounts.len(),
                                                accounts_proposed = rpc_sub_accounts_proposed.len(),
                                                api_version = rpc_api_version,
                                                "updated WS RPC subscribe state"
                                            );
                                        } else if cmd == "unsubscribe" {
                                            if let Some(arr) = val.get("streams").and_then(|s| s.as_array()) {
                                                for stream in arr.iter().filter_map(|x| x.as_str()) {
                                                    match stream {
                                                        "ledger" => rpc_sub_ledger = false,
                                                        "ledger_seen" => rpc_sub_ledger_seen = false,
                                                        "transactions" => {
                                                            rpc_sub_transactions = false;
                                                        }
                                                        "transactions_proposed" => {
                                                            rpc_sub_transactions_proposed = false;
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
                                            if let Some(arr) = val.get("accounts_proposed").and_then(|a| a.as_array()) {
                                                for acct in arr.iter().filter_map(|x| x.as_str()) {
                                                    rpc_sub_accounts_proposed.remove(acct);
                                                }
                                            }
                                            stream_sub_guard.set_active(
                                                rpc_sub_ledger
                                                    || rpc_sub_transactions
                                                    || rpc_sub_transactions_proposed
                                                    || !rpc_sub_accounts.is_empty()
                                                    || !rpc_sub_accounts_proposed.is_empty(),
                                            );
                                            debug!(
                                                %ip,
                                                ledger = rpc_sub_ledger,
                                                transactions = rpc_sub_transactions,
                                                transactions_proposed = rpc_sub_transactions_proposed,
                                                accounts = rpc_sub_accounts.len(),
                                                accounts_proposed = rpc_sub_accounts_proposed.len(),
                                                "updated WS RPC unsubscribe state"
                                            );
                                        } else if cmd == "path_find" {
                                            let id = val
                                                .get("id")
                                                .cloned()
                                                .unwrap_or(serde_json::Value::Null);
                                            let subcmd = val
                                                .get("subcommand")
                                                .and_then(|s| s.as_str());
                                            match subcmd {
                                                Some("create") => {
                                                    match val.get("source_account") {
                                                        None => {
                                                            let err_j = serde_json::json!({
                                                                "id": id,
                                                                "status": "error",
                                                                "type": "response",
                                                                "error": "srcActMissing",
                                                                "error_code": 66,
                                                                "error_message": "Missing field 'source_account'."
                                                            })
                                                            .to_string();
                                                            if !ws_send_timeout(&state, &mut ws_tx, Message::Text(err_j)).await {
                                                                break;
                                                            }
                                                            continue;
                                                        }
                                                        Some(v)
                                                            if !v.as_str().is_some_and(|s| {
                                                                s.len() <= 40
                                                                    && xrpl_crypto::AccountId::from_base58(s)
                                                                        .is_ok()
                                                            }) =>
                                                        {
                                                            let err_j = serde_json::json!({
                                                                "id": id,
                                                                "status": "error",
                                                                "type": "response",
                                                                "error": "srcActMalformed",
                                                                "error_code": 65,
                                                                "error_message": "Malformed field 'source_account'."
                                                            })
                                                            .to_string();
                                                            if !ws_send_timeout(&state, &mut ws_tx, Message::Text(err_j)).await {
                                                                break;
                                                            }
                                                            continue;
                                                        }
                                                        Some(_) => {}
                                                    }
                                                    match val.get("destination_account") {
                                                        None => {
                                                            let err_j = serde_json::json!({
                                                                "id": id,
                                                                "status": "error",
                                                                "type": "response",
                                                                "error": "dstActMissing",
                                                                "error_code": 49,
                                                                "error_message": "Missing field 'destination_account'."
                                                            })
                                                            .to_string();
                                                            if !ws_send_timeout(&state, &mut ws_tx, Message::Text(err_j)).await {
                                                                break;
                                                            }
                                                            continue;
                                                        }
                                                        Some(v)
                                                            if !v.as_str().is_some_and(|s| {
                                                                s.len() <= 40
                                                                    && xrpl_crypto::AccountId::from_base58(s)
                                                                        .is_ok()
                                                            }) =>
                                                        {
                                                            let err_j = serde_json::json!({
                                                                "id": id,
                                                                "status": "error",
                                                                "type": "response",
                                                                "error": "dstActMalformed",
                                                                "error_code": 48,
                                                                "error_message": "Malformed field 'destination_account'."
                                                            })
                                                            .to_string();
                                                            if !ws_send_timeout(&state, &mut ws_tx, Message::Text(err_j)).await {
                                                                break;
                                                            }
                                                            continue;
                                                        }
                                                        Some(_) => {}
                                                    }
                                                    if val.get("destination_amount").is_none() {
                                                        let err_j = serde_json::json!({
                                                            "id": id,
                                                            "status": "error",
                                                            "type": "response",
                                                            "error": "invalidParams",
                                                            "error_code": 31,
                                                            "error_message": "Missing field 'destination_amount'."
                                                        })
                                                        .to_string();
                                                        if !ws_send_timeout(&state, &mut ws_tx, Message::Text(err_j)).await {
                                                            break;
                                                        }
                                                        continue;
                                                    }
                                                    // Acquire per-connection inflight permit BEFORE
                                                    // mutating subscription state or reserving a
                                                    // PathFindSubGuard slot.
                                                    let Ok(conn_permit) =
                                                        Arc::clone(&conn_inflight)
                                                            .try_acquire_owned()
                                                    else {
                                                        state
                                                            .rate_limited_requests
                                                            .fetch_add(1, Ordering::Relaxed);
                                                        let err_j = serde_json::json!({
                                                            "id": id,
                                                            "status": "error",
                                                            "error": "slowDown",
                                                            "error_message": "too many concurrent requests on this connection"
                                                        })
                                                        .to_string();
                                                        if !ws_send_timeout(&state, &mut ws_tx, Message::Text(err_j)).await {
                                                            break;
                                                        }
                                                        continue;
                                                    };
                                                    let Some(create_gen) =
                                                        path_find_sub_guard.begin_create()
                                                    else {
                                                        state
                                                            .rate_limited_requests
                                                            .fetch_add(1, Ordering::Relaxed);
                                                        let err_j = serde_json::json!({
                                                            "id": id,
                                                            "status": "error",
                                                            "type": "response",
                                                            "error": "slowDown",
                                                            "error_message": "too many active path_find subscriptions; try again shortly"
                                                        })
                                                        .to_string();
                                                        if !ws_send_timeout(&state, &mut ws_tx, Message::Text(err_j)).await {
                                                            break;
                                                        }
                                                        continue;
                                                    };
                                                    let mut pf_map =
                                                        val.as_object().cloned().unwrap_or_default();
                                                    pf_map.remove("command");
                                                    pf_map.remove("id");
                                                    pf_map.remove("subcommand");
                                                    let pf_params =
                                                        serde_json::Value::Object(pf_map);
                                                    let st = Arc::clone(&state);
                                                    let reply_tx = direct_tx.clone();
                                                    let mut closed_rx = ws_closed_rx.clone();
                                                    let pf_inner =
                                                        Arc::clone(&path_find_sub_guard.inner);
                                                    tokio::spawn(async move {
                                                        let _conn_permit = conn_permit;
                                                        if reply_tx.is_closed() {
                                                            return;
                                                        }
                                                        let t0 = Instant::now();
                                                        let (res, backend) = tokio::select! {
                                                            biased;
                                                            _ = closed_rx.changed() => return,
                                                            out = rpc::run_ws_path_find_request(&st, &pf_params, &id) => out,
                                                        };
                                                        if reply_tx.is_closed() {
                                                            return;
                                                        }
                                                        let ok = res
                                                            .get("status")
                                                            .and_then(|s| s.as_str())
                                                            == Some("success");
                                                        // Commit subscription only if initial `create`
                                                        // succeeded and generation is still current;
                                                        // otherwise roll back the reserved slot.
                                                        {
                                                            let mut g = pf_inner
                                                                .lock()
                                                                .unwrap_or_else(|e| e.into_inner());
                                                            if g.generation == create_gen {
                                                                if ok {
                                                                    g.params = Some(pf_params);
                                                                } else if g.slot_held {
                                                                    g.slot_held = false;
                                                                    st.release_path_find_sub(ip);
                                                                }
                                                            }
                                                        }
                                                        st.rpc_telemetry.record_with_backend(
                                                            "path_find",
                                                            backend,
                                                            ok,
                                                            t0.elapsed().as_millis() as u32,
                                                        );
                                                        let _ = reply_tx
                                                            .send(QueuedWsReply {
                                                                payload: res.to_string(),
                                                                _conn_bytes: None,
                                                                _global_bytes: None,
                                                            })
                                                            .await;
                                                    });
                                                    continue;
                                                }
                                                Some("status") => {
                                                    let Some((_, pf_params)) =
                                                        path_find_sub_guard.active_snapshot()
                                                    else {
                                                        let err_j = serde_json::json!({
                                                            "id": id,
                                                            "status": "error",
                                                            "type": "response",
                                                            "error": "noCurrent",
                                                            "error_code": 18,
                                                            "error_message": "No path_find request is currently active."
                                                        })
                                                        .to_string();
                                                        if !ws_send_timeout(&state, &mut ws_tx, Message::Text(err_j)).await {
                                                            break;
                                                        }
                                                        continue;
                                                    };
                                                    let Ok(conn_permit) =
                                                        Arc::clone(&conn_inflight)
                                                            .try_acquire_owned()
                                                    else {
                                                        state
                                                            .rate_limited_requests
                                                            .fetch_add(1, Ordering::Relaxed);
                                                        let err_j = serde_json::json!({
                                                            "id": id,
                                                            "status": "error",
                                                            "error": "slowDown",
                                                            "error_message": "too many concurrent requests on this connection"
                                                        })
                                                        .to_string();
                                                        if !ws_send_timeout(&state, &mut ws_tx, Message::Text(err_j)).await {
                                                            break;
                                                        }
                                                        continue;
                                                    };
                                                    let st = Arc::clone(&state);
                                                    let reply_tx = direct_tx.clone();
                                                    let mut closed_rx = ws_closed_rx.clone();
                                                    tokio::spawn(async move {
                                                        let _conn_permit = conn_permit;
                                                        if reply_tx.is_closed() {
                                                            return;
                                                        }
                                                        let t0 = Instant::now();
                                                        let (res, backend) = tokio::select! {
                                                            biased;
                                                            _ = closed_rx.changed() => return,
                                                            out = rpc::run_ws_path_find_request(&st, &pf_params, &id) => out,
                                                        };
                                                        if reply_tx.is_closed() {
                                                            return;
                                                        }
                                                        let ok = res
                                                            .get("status")
                                                            .and_then(|s| s.as_str())
                                                            == Some("success");
                                                        st.rpc_telemetry.record_with_backend(
                                                            "path_find",
                                                            backend,
                                                            ok,
                                                            t0.elapsed().as_millis() as u32,
                                                        );
                                                        let _ = reply_tx
                                                            .send(QueuedWsReply {
                                                                payload: res.to_string(),
                                                                _conn_bytes: None,
                                                                _global_bytes: None,
                                                            })
                                                            .await;
                                                    });
                                                    continue;
                                                }
                                                Some("close") => {
                                                    let resp_j = if path_find_sub_guard.close() {
                                                        serde_json::json!({
                                                            "id": id,
                                                            "status": "success",
                                                            "type": "response",
                                                            "result": {
                                                                "closed": true,
                                                                "status": "success"
                                                            }
                                                        })
                                                        .to_string()
                                                    } else {
                                                        serde_json::json!({
                                                            "id": id,
                                                            "status": "error",
                                                            "type": "response",
                                                            "error": "noCurrent",
                                                            "error_code": 18,
                                                            "error_message": "No path_find request is currently active."
                                                        })
                                                        .to_string()
                                                    };
                                                    if !ws_send_timeout(&state, &mut ws_tx, Message::Text(resp_j)).await {
                                                        break;
                                                    }
                                                    continue;
                                                }
                                                Some(other) => {
                                                    let err_j = serde_json::json!({
                                                        "id": id,
                                                        "status": "error",
                                                        "type": "response",
                                                        "error": "invalidParams",
                                                        "error_code": 31,
                                                        "error_message": format!("Invalid subcommand '{other}'.")
                                                    })
                                                    .to_string();
                                                    if !ws_send_timeout(&state, &mut ws_tx, Message::Text(err_j)).await {
                                                        break;
                                                    }
                                                    continue;
                                                }
                                                None => {
                                                    let err_j = serde_json::json!({
                                                        "id": id,
                                                        "status": "error",
                                                        "type": "response",
                                                        "error": "invalidParams",
                                                        "error_code": 31,
                                                        "error_message": "Missing field 'subcommand'."
                                                    })
                                                    .to_string();
                                                    if !ws_send_timeout(&state, &mut ws_tx, Message::Text(err_j)).await {
                                                        break;
                                                    }
                                                    continue;
                                                }
                                            }
                                        }
                                        if let Some((raw_reply, backend)) =
                                            try_sync_ws_cheap_cache(&state, cmd, &val)
                                        {
                                            if direct_tx
                                                .try_send(QueuedWsReply {
                                                    payload: raw_reply,
                                                    _conn_bytes: None,
                                                    _global_bytes: None,
                                                })
                                                .is_ok()
                                            {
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
                                        let conn_bytes_sem = Arc::clone(&conn_outbound_bytes);
                                        let mut closed_rx = ws_closed_rx.clone();
                                        let cmd_owned = cmd.to_owned();
                                        let param_keys = extract_param_keys(&val);
                                        let req_id = val
                                            .get("id")
                                            .cloned()
                                            .unwrap_or(serde_json::Value::Null);
                                        tokio::spawn(async move {
                                            let _conn_permit = conn_permit;
                                            if reply_tx.is_closed() {
                                                return;
                                            }
                                            let t0 = Instant::now();
                                            let fast_res = tokio::select! {
                                                biased;
                                                _ = closed_rx.changed() => return,
                                                out = try_fast_ws_rpc_cache(&st, &cmd_owned, &val) => out,
                                            };
                                            if let Some((fast_reply, backend)) = fast_res {
                                                if reply_tx.is_closed() {
                                                    return;
                                                }
                                                let queued = match fast_reply {
                                                    rpc::FastWsReply::Prebuilt(s) => {
                                                        match try_acquire_ws_outbound_budget(
                                                            &conn_bytes_sem,
                                                            &st.ws_outbound_byte_sem,
                                                            s.len(),
                                                        ) {
                                                            Some((cb, gb)) => QueuedWsReply {
                                                                payload: s,
                                                                _conn_bytes: Some(cb),
                                                                _global_bytes: Some(gb),
                                                            },
                                                            None => {
                                                                st.rate_limited_requests
                                                                    .fetch_add(1, Ordering::Relaxed);
                                                                ws_slowdown_reply(
                                                                    &req_id,
                                                                    "outbound reply buffer full; read responses faster",
                                                                )
                                                            }
                                                        }
                                                    }
                                                    rpc::FastWsReply::RawResult(raw) => {
                                                        let needed = raw.len().saturating_add(64);
                                                        match try_acquire_ws_outbound_budget(
                                                            &conn_bytes_sem,
                                                            &st.ws_outbound_byte_sem,
                                                            needed,
                                                        ) {
                                                            Some((cb, gb)) => QueuedWsReply {
                                                                payload: rpc::splice_ws_cached_reply(
                                                                    &req_id, &raw,
                                                                ),
                                                                _conn_bytes: Some(cb),
                                                                _global_bytes: Some(gb),
                                                            },
                                                            None => {
                                                                st.rate_limited_requests
                                                                    .fetch_add(1, Ordering::Relaxed);
                                                                ws_slowdown_reply(
                                                                    &req_id,
                                                                    "outbound reply buffer full; read responses faster",
                                                                )
                                                            }
                                                        }
                                                    }
                                                    rpc::FastWsReply::SlowDown => {
                                                        st.rate_limited_requests
                                                            .fetch_add(1, Ordering::Relaxed);
                                                        ws_slowdown_reply(
                                                            &req_id,
                                                            "server busy with oversized response; retry shortly",
                                                        )
                                                    }
                                                };
                                                st.rpc_telemetry.record_with_backend(
                                                    &cmd_owned,
                                                    backend,
                                                    true,
                                                    t0.elapsed().as_millis() as u32,
                                                );
                                                let _ = reply_tx.send(queued).await;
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
                                            let approx = json_value_approx_bytes(&res);
                                            let queued = match try_acquire_ws_outbound_budget(
                                                &conn_bytes_sem,
                                                &st.ws_outbound_byte_sem,
                                                approx,
                                            ) {
                                                Some((cb, gb)) => QueuedWsReply {
                                                    payload: res.to_string(),
                                                    _conn_bytes: Some(cb),
                                                    _global_bytes: Some(gb),
                                                },
                                                None => {
                                                    st.rate_limited_requests
                                                        .fetch_add(1, Ordering::Relaxed);
                                                    ws_slowdown_reply(
                                                        &req_id,
                                                        "outbound reply buffer full; read responses faster",
                                                    )
                                                }
                                            };
                                            let _ = reply_tx.send(queued).await;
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
                    Some(Ok(Message::Binary(_))) => {
                        bad_frames += 1;
                        if bad_frames >= MAX_BAD_FRAMES {
                            state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
                            state.ban_ip(ip, Duration::from_secs(300)).await;
                            warn!(%ip, "banned client for 5m due to repeated unexpected binary frames");
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                }
            }
        }
    }
    drop(slot);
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

const MAX_CONCURRENT_STATIC_RESPONSES: usize = 64;
const MAX_PER_IP_STATIC_RESPONSES: usize = 8;
const STATIC_STREAM_CHUNK_BYTES: usize = 16 * 1024;
static STATIC_RESPONSE_SEM: std::sync::LazyLock<Arc<Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(Semaphore::new(MAX_CONCURRENT_STATIC_RESPONSES)));
static STATIC_PER_IP_INFLIGHT: std::sync::LazyLock<std::sync::Mutex<HashMap<IpAddr, usize>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

struct StaticIpPermit(IpAddr);

impl Drop for StaticIpPermit {
    fn drop(&mut self) {
        let mut map = STATIC_PER_IP_INFLIGHT
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(cnt) = map.get_mut(&self.0) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                map.remove(&self.0);
            }
        }
    }
}

fn try_acquire_static_ip_permit(ip: IpAddr) -> Option<StaticIpPermit> {
    let mut map = STATIC_PER_IP_INFLIGHT
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if !map.contains_key(&ip) && map.len() >= MAX_RATE_LIMIT_IPS {
        return None;
    }
    let cnt = map.entry(ip).or_insert(0);
    if *cnt >= MAX_PER_IP_STATIC_RESPONSES {
        return None;
    }
    *cnt += 1;
    Some(StaticIpPermit(ip))
}

async fn static_handler(
    uri: Uri,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Response {
    let (client_ip, _) = extract_client_ip_with_edge(
        &headers,
        remote_addr.ip(),
        state.config.trust_cf_headers,
        state.config.edge_secret.as_deref(),
    );
    static_handler_with_sem(uri, client_ip, state, Arc::clone(&STATIC_RESPONSE_SEM)).await
}

async fn static_handler_with_sem(
    uri: Uri,
    client_ip: IpAddr,
    state: Arc<AppState>,
    sem: Arc<Semaphore>,
) -> Response {
    let Some(root) = &state.config.static_dir else {
        return (
            StatusCode::NOT_FOUND,
            "xrpl-light-relay: connect via WebSocket at /ws, health at /health, UNL at /unl",
        )
            .into_response();
    };

    if state.is_ip_banned(client_ip).await {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "120")],
        )
            .into_response();
    }
    let Some(ip_permit) = try_acquire_static_ip_permit(client_ip) else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "120")],
        )
            .into_response();
    };

    let Ok(permit) = sem.try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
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

    let Ok(file) = tokio::fs::File::open(&canonical_file).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(meta) = file.metadata().await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !meta.is_file() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let file_len = meta.len();
    if file_len > MAX_STATIC_FILE_BYTES {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }

    let mime = mime_for_path(&canonical_file);
    let cache_ctl = match canonical_file
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
    {
        "wasm" | "png" | "jpg" | "jpeg" | "webp" | "svg" => "public, max-age=3600, s-maxage=3600",
        _ => "no-cache, must-revalidate",
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    if let Ok(cl) = HeaderValue::from_str(&file_len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, cl);
    }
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
    let limited = tokio::io::AsyncReadExt::take(file, file_len);
    let stream_state = Arc::clone(&state);
    let stream = futures_util::stream::unfold(
        Some((limited, permit, ip_permit, stream_state)),
        |st| async move {
            let (mut reader, permit, ip_permit, app_state) = st?;
            let mut buf = vec![0u8; STATIC_STREAM_CHUNK_BYTES];
            match tokio::io::AsyncReadExt::read(&mut reader, &mut buf).await {
                Ok(0) => None,
                Ok(n) => {
                    buf.truncate(n);
                    app_state.consume_bandwidth(n).await;
                    Some((
                        Ok::<Vec<u8>, std::io::Error>(buf),
                        Some((reader, permit, ip_permit, app_state)),
                    ))
                }
                Err(e) => Some((Err(e), None)),
            }
        },
    );
    (StatusCode::OK, headers, Body::from_stream(stream)).into_response()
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

/// Applies a fetched UNL document to `edge_verifier`, `overlay`, and `cached_unl`.
/// Returns `true` when `cached_unl` remains hydrated, or `false` when it is cleared/empty
/// (including after a verified master-signed publisher key revocation).
async fn apply_fetched_unl(st: &AppState, body: String, now_re: u32) -> bool {
    let (unl_res, unl_empty) = {
        let mut ev = st.edge_verifier.write().await;
        let res = ev.ingest_unl(&body, now_re);
        let unl_empty = ev.unl_count() == 0;
        // Always sync trusted signers (including empty set on publisher revocation).
        if res.is_ok() || unl_empty {
            st.overlay
                .set_trusted_signers(Some(ev.trusted_signer_keys()));
        }
        (res, unl_empty)
    };
    match unl_res {
        Ok(sum) => {
            info!(
                seq = sum.sequence,
                validators = sum.validator_count,
                quorum = sum.quorum_required,
                "hydrated edge UNL filter"
            );
            *st.cached_unl.write().await = Some(axum::body::Bytes::from(body));
            true
        }
        Err(e) if unl_empty => {
            warn!(
                error = %e,
                url = %st.config.unl_url,
                "UNL publisher revoked or validator set cleared; clearing cached_unl"
            );
            *st.cached_unl.write().await = None;
            false
        }
        Err(e) => {
            warn!(
                error = %e,
                url = %st.config.unl_url,
                "rejected invalid UNL document; preserving previous cached_unl"
            );
            st.cached_unl.read().await.is_some()
        }
    }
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
    fn extract_client_ip_honors_client_hash_only_when_edge_authenticated() {
        let proxy: IpAddr = "172.18.0.3".parse().unwrap();
        let public_peer: IpAddr = "198.51.100.7".parse().unwrap();

        let mut h1 = HeaderMap::new();
        h1.insert(
            "x-challenger-client-hash",
            "0123456789abcdef".parse().unwrap(),
        );
        h1.insert("cf-connecting-ip", "203.0.113.9".parse().unwrap());

        // Without edge_secret (community relay), X-Challenger-Client-Hash MUST be ignored
        // and fall through to CF-Connecting-IP (when behind trusted proxy) or peer_ip.
        assert_eq!(
            extract_client_ip(&h1, proxy, true),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        let (no_secret_ip, no_secret_edge) = extract_client_ip_with_edge(&h1, proxy, true, None);
        assert!(!no_secret_edge);
        assert_eq!(no_secret_ip, "203.0.113.9".parse::<IpAddr>().unwrap());

        // On core relays with edge_secret configured, unauthenticated X-Challenger-Client-Hash
        // MUST be ignored (falls back to CF-Connecting-IP, not the spoofed hash).
        let (unauth_ip, edge_ok) = extract_client_ip_with_edge(&h1, proxy, true, Some("s3cr3t"));
        assert!(!edge_ok);
        assert_eq!(unauth_ip, "203.0.113.9".parse::<IpAddr>().unwrap());

        // With valid X-Challenger-Edge-Key and no IP headers, X-Challenger-Client-Hash IS honored.
        let mut h_auth_1 = HeaderMap::new();
        h_auth_1.insert("x-challenger-edge-key", "s3cr3t".parse().unwrap());
        h_auth_1.insert(
            "x-challenger-client-hash",
            "0123456789abcdef".parse().unwrap(),
        );
        let mut h_auth_2 = HeaderMap::new();
        h_auth_2.insert("x-challenger-edge-key", "s3cr3t".parse().unwrap());
        h_auth_2.insert(
            "x-challenger-client-hash",
            "fedcba9876543210".parse().unwrap(),
        );

        let (b1, ok1) = extract_client_ip_with_edge(&h_auth_1, public_peer, false, Some("s3cr3t"));
        let (b2, ok2) = extract_client_ip_with_edge(&h_auth_2, public_peer, false, Some("s3cr3t"));
        assert!(ok1 && ok2);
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
    fn spoofed_rfc2544_cf_connecting_ip_does_not_grant_allowlist_or_tester() {
        let proxy: IpAddr = "172.18.0.3".parse().unwrap();

        // Spoofing LOADTEST_SYNTHETIC_IP (198.18.0.254) via CF-Connecting-IP without X-Challenger-Loadtest
        // must NOT yield 198.18.0.254 (falls back to peer_ip).
        let mut spoof_loadtest = HeaderMap::new();
        spoof_loadtest.insert("cf-connecting-ip", "198.18.0.254".parse().unwrap());
        let (ip_lt, _) = extract_client_ip_with_edge(&spoof_loadtest, proxy, true, None);
        assert_eq!(ip_lt, proxy);
        assert_ne!(ip_lt, LOADTEST_SYNTHETIC_IP);

        // IPv4-mapped IPv6 form (::ffff:198.18.0.254) must also be rejected.
        let mut spoof_v6 = HeaderMap::new();
        spoof_v6.insert("cf-connecting-ip", "::ffff:198.18.0.254".parse().unwrap());
        let (ip_v6, _) = extract_client_ip_with_edge(&spoof_v6, proxy, true, None);
        assert_eq!(ip_v6, proxy);
        assert_ne!(ip_v6, LOADTEST_SYNTHETIC_IP);

        // Spoofing tester synthetic IP (198.18.1.1) via X-Challenger-Client-IP even with edge_secret
        // must also be rejected.
        let mut spoof_tester = HeaderMap::new();
        spoof_tester.insert("x-challenger-edge-key", "s3cr3t".parse().unwrap());
        spoof_tester.insert("x-challenger-client-ip", "198.18.1.1".parse().unwrap());
        let (ip_t, edge_ok) =
            extract_client_ip_with_edge(&spoof_tester, proxy, true, Some("s3cr3t"));
        assert!(edge_ok);
        assert_eq!(ip_t, proxy);
        assert_ne!(ip_t, tester_synthetic_ip(0));
    }

    #[test]
    fn metrics_access_denies_forwarded_public_even_with_edge_key() {
        let internal: IpAddr = "127.0.0.1".parse().unwrap();
        let tailscale: IpAddr = "100.64.1.2".parse().unwrap();
        let external: IpAddr = "198.51.100.7".parse().unwrap();

        // Direct internal / Tailscale without forwarding headers: allowed.
        assert!(status::is_metrics_access_allowed(
            &HeaderMap::new(),
            internal
        ));
        assert!(status::is_metrics_access_allowed(
            &HeaderMap::new(),
            tailscale
        ));

        // Direct external IP: denied even with edge key.
        let mut with_edge = HeaderMap::new();
        with_edge.insert("x-challenger-edge-key", "super-secret".parse().unwrap());
        assert!(!status::is_metrics_access_allowed(&with_edge, external));

        // Forwarded public request via internal proxy with edge key: MUST be denied.
        let mut forwarded = HeaderMap::new();
        forwarded.insert("x-challenger-edge-key", "super-secret".parse().unwrap());
        forwarded.insert("cf-connecting-ip", "203.0.113.5".parse().unwrap());
        assert!(!status::is_metrics_access_allowed(&forwarded, internal));

        let mut xff = HeaderMap::new();
        xff.insert("x-challenger-edge", "super-secret".parse().unwrap());
        xff.insert("x-forwarded-for", "203.0.113.5".parse().unwrap());
        assert!(!status::is_metrics_access_allowed(&xff, internal));
    }

    #[test]
    fn ct_eq_and_cli_config_debug_redaction() {
        assert!(ct_eq(b"secret-token-123", b"secret-token-123"));
        assert!(!ct_eq(b"secret-token-123", b"secret-token-124"));
        assert!(!ct_eq(b"short", b"much-longer-secret"));
        assert!(ct_eq(b"", b""));
        assert!(!ct_eq(b"", b"a"));

        let mut cfg = parse_args_from(std::iter::empty::<&str>()).unwrap();
        cfg.edge_secret = Some("EDGE_SUPER_SECRET_XYZ".to_owned());
        cfg.loadtest_key = Some("LOADTEST_SUPER_SECRET_XYZ".to_owned());
        cfg.tester_keys = vec![
            "TESTER_KEY_ALPHA_123".to_owned(),
            "TESTER_KEY_BETA_456".to_owned(),
        ];
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("EDGE_SUPER_SECRET_XYZ"));
        assert!(!dbg.contains("LOADTEST_SUPER_SECRET_XYZ"));
        assert!(!dbg.contains("TESTER_KEY_ALPHA_123"));
        assert!(!dbg.contains("TESTER_KEY_BETA_456"));
        assert!(dbg.contains("<redacted>"));
        assert!(dbg.contains("<2 redacted>"));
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
            proof_cache: RwLock::new(ProofCache::new()),
            proof_neg_cache: RwLock::new(HashMap::new()),
            hot_state_keys: std::sync::Mutex::new(HashMap::new()),
            fetch_closed_txs_sem: Arc::new(Semaphore::new(FETCH_CLOSED_TXS_CONCURRENCY)),
            hot_prewarm_sem: Arc::new(Semaphore::new(HOT_PREWARM_CONCURRENCY)),
            pending_closed_ledgers: std::sync::Mutex::new((0, std::collections::BTreeMap::new())),
            hot_hub_rpcs: std::sync::Mutex::new(HashMap::new()),
            recent_tx_hashes: Mutex::new(HashMap::new()),
            banned_ips: Mutex::new(HashMap::new()),
            proof_rr: AtomicUsize::new(0),
            discovered_peers: Mutex::new(VecDeque::new()),
            cached_unl: RwLock::new(None),
            cached_health: RwLock::new(None),
            edge_verifier: RwLock::new(edge_verifier),
            verified_fee_cache: std::sync::Mutex::new(None),
            live_fee_cache: RwLock::new(None),
            live_fee_refresh_lock: Mutex::new(()),
            recent_headers: RwLock::new(VecDeque::new()),
            recent_validations: RwLock::new(VecDeque::new()),
            latest_ledger_seq: AtomicU64::new(0),
            active_clients: AtomicUsize::new(0),
            compact_clients: AtomicUsize::new(0),
            mesh_clients: AtomicUsize::new(0),
            rpc_stream_subscribers: AtomicUsize::new(0),
            active_path_find_subs: std::sync::Mutex::new(HashMap::new()),
            active_path_find_total: AtomicUsize::new(0),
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
            hub_read_cache: RwLock::new(rpc::HubReadCache::new()),
            hub_read_inflight: std::sync::Mutex::new(HashMap::new()),
            hub_inflight_gen: AtomicU64::new(1),
            ws_outbound_byte_sem: Arc::new(Semaphore::new(WS_GLOBAL_OUTBOUND_MAX_BYTES)),
            ws_stream_byte_sem: Arc::new(Semaphore::new(WS_GLOBAL_STREAM_MAX_BYTES)),
            cheap_rpc_cache: std::sync::RwLock::new(None),
            inflight_per_ip: std::sync::Mutex::new(HashMap::new()),
            rpc_http: reqwest::Client::builder()
                .timeout(Duration::from_secs(8))
                .build()
                .unwrap(),
            lakehouse: None,
            vpn_exit: vpn::VpnExitState::new(vpn::VpnExitConfig::default()),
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

    #[test]
    fn ban_ip_evicts_earliest_expiring_when_at_capacity() {
        let mut bans: HashMap<IpAddr, Instant> = HashMap::new();
        let t0 = Instant::now();
        let earliest_ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000));
        insert_ban_bounded(&mut bans, earliest_ip, t0, Duration::from_secs(10));
        for i in 1..MAX_RATE_LIMIT_IPS as u32 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            insert_ban_bounded(&mut bans, ip, t0, Duration::from_secs(300));
        }
        assert_eq!(bans.len(), MAX_RATE_LIMIT_IPS);

        let new_ip: IpAddr = "203.0.113.77".parse().unwrap();
        insert_ban_bounded(&mut bans, new_ip, t0, Duration::from_secs(300));
        assert_eq!(bans.len(), MAX_RATE_LIMIT_IPS);
        assert!(bans.contains_key(&new_ip));
        assert!(!bans.contains_key(&earliest_ip));
    }

    #[tokio::test]
    async fn proxy_rpc_fails_closed_without_quorum_and_enforces_hub_sem() {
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
            proof_cache: RwLock::new(ProofCache::new()),
            proof_neg_cache: RwLock::new(HashMap::new()),
            hot_state_keys: std::sync::Mutex::new(HashMap::new()),
            fetch_closed_txs_sem: Arc::new(Semaphore::new(FETCH_CLOSED_TXS_CONCURRENCY)),
            hot_prewarm_sem: Arc::new(Semaphore::new(HOT_PREWARM_CONCURRENCY)),
            pending_closed_ledgers: std::sync::Mutex::new((0, std::collections::BTreeMap::new())),
            hot_hub_rpcs: std::sync::Mutex::new(HashMap::new()),
            recent_tx_hashes: Mutex::new(HashMap::new()),
            banned_ips: Mutex::new(HashMap::new()),
            proof_rr: AtomicUsize::new(0),
            discovered_peers: Mutex::new(VecDeque::new()),
            cached_unl: RwLock::new(None),
            cached_health: RwLock::new(None),
            edge_verifier: RwLock::new(edge_verifier),
            verified_fee_cache: std::sync::Mutex::new(None),
            live_fee_cache: RwLock::new(None),
            live_fee_refresh_lock: Mutex::new(()),
            recent_headers: RwLock::new(VecDeque::new()),
            recent_validations: RwLock::new(VecDeque::new()),
            latest_ledger_seq: AtomicU64::new(0),
            active_clients: AtomicUsize::new(0),
            compact_clients: AtomicUsize::new(0),
            mesh_clients: AtomicUsize::new(0),
            rpc_stream_subscribers: AtomicUsize::new(0),
            active_path_find_subs: std::sync::Mutex::new(HashMap::new()),
            active_path_find_total: AtomicUsize::new(0),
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
            hub_rpc_sem: Arc::new(Semaphore::new(1)),
            heavy_hub_sem: Arc::new(Semaphore::new(8)),
            hub_read_cache: RwLock::new(rpc::HubReadCache::new()),
            hub_read_inflight: std::sync::Mutex::new(HashMap::new()),
            hub_inflight_gen: AtomicU64::new(1),
            ws_outbound_byte_sem: Arc::new(Semaphore::new(WS_GLOBAL_OUTBOUND_MAX_BYTES)),
            ws_stream_byte_sem: Arc::new(Semaphore::new(WS_GLOBAL_STREAM_MAX_BYTES)),
            cheap_rpc_cache: std::sync::RwLock::new(None),
            inflight_per_ip: std::sync::Mutex::new(HashMap::new()),
            rpc_http: reqwest::Client::builder()
                .timeout(Duration::from_secs(8))
                .build()
                .unwrap(),
            lakehouse: None,
            vpn_exit: vpn::VpnExitState::new(vpn::VpnExitConfig::default()),
            started_at: Instant::now(),
        });

        // [H-7] Without any quorum-validated ledger header, proxy_rippled_rpc fails closed with noNetwork.
        let (no_net_res, _) = proxy_rippled_rpc(
            &state,
            "tx",
            &serde_json::json!({"command": "tx", "transaction": "aa".repeat(32)}),
            &serde_json::json!(1),
        )
        .await;
        assert_eq!(no_net_res["error"], "noNetwork");

        // Record a quorum header so proxy_rippled_rpc proceeds past the quorum check.
        state
            .record_quorum_header(Hash256([0x11; 32]), 50_000, Arc::new(vec![0u8; 119]))
            .await;

        // [M-9] Saturate hub_rpc_sem and verify both proxy_rippled_rpc and http_rpc_handler fail fast with slowDown.
        let permit = state.hub_rpc_sem.try_acquire().unwrap();
        let (busy_res, _) = proxy_rippled_rpc(
            &state,
            "tx",
            &serde_json::json!({"command": "tx", "transaction": "aa".repeat(32)}),
            &serde_json::json!(2),
        )
        .await;
        assert_eq!(busy_res["error"], "slowDown");

        let addr: SocketAddr = "203.0.113.55:44321".parse().unwrap();
        // Local-only HTTP RPC (`ping`) does NOT consume hub_rpc_sem and succeeds even when saturated.
        let local_resp = http_rpc_handler(
            HeaderMap::new(),
            ConnectInfo(addr),
            State(Arc::clone(&state)),
            axum::body::Bytes::from_static(br#"{"method":"ping"}"#),
        )
        .await;
        assert_eq!(local_resp.status(), StatusCode::OK);

        // Hub-proxied HTTP RPC (`tx`) fails fast with 429 slowDown when hub_rpc_sem is saturated.
        let tx_body = format!(
            r#"{{"method":"tx","params":[{{"transaction":"{}"}}]}}"#,
            "aa".repeat(32)
        );
        let resp = http_rpc_handler(
            HeaderMap::new(),
            ConnectInfo(addr),
            State(Arc::clone(&state)),
            axum::body::Bytes::from(tx_body),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        let body_bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
        let body_json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(body_json["result"]["error"], "slowDown");
        drop(permit);

        // Once the semaphore permit is released, http_rpc_handler serves requests normally.
        let ok_resp = http_rpc_handler(
            HeaderMap::new(),
            ConnectInfo(addr),
            State(Arc::clone(&state)),
            axum::body::Bytes::from_static(br#"{"method":"ping"}"#),
        )
        .await;
        assert_eq!(ok_resp.status(), StatusCode::OK);

        // Saturating heavy_hub_sem must reject heavy HTTP RPCs immediately with 429 slowDown
        // without blocking or depleting hub_rpc_sem, while lightweight RPCs continue succeeding.
        let _heavy_permits = state.heavy_hub_sem.acquire_many(8).await.unwrap();
        let heavy_resp = http_rpc_handler(
            HeaderMap::new(),
            ConnectInfo(addr),
            State(Arc::clone(&state)),
            axum::body::Bytes::from_static(br#"{"method":"ledger_data","params":[{}]}"#),
        )
        .await;
        assert_eq!(heavy_resp.status(), StatusCode::TOO_MANY_REQUESTS);
        let heavy_bytes = axum::body::to_bytes(heavy_resp.into_body(), 4096)
            .await
            .unwrap();
        let heavy_json: serde_json::Value = serde_json::from_slice(&heavy_bytes).unwrap();
        assert_eq!(heavy_json["result"]["error"], "slowDown");
        assert_eq!(state.hub_rpc_sem.available_permits(), 1);

        let light_resp = http_rpc_handler(
            HeaderMap::new(),
            ConnectInfo(addr),
            State(Arc::clone(&state)),
            axum::body::Bytes::from_static(br#"{"method":"ping"}"#),
        )
        .await;
        assert_eq!(light_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn submit_tx_hardening_rejects_invalid_and_skips_dedup_on_zero_peers() {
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
            proof_cache: RwLock::new(ProofCache::new()),
            proof_neg_cache: RwLock::new(HashMap::new()),
            hot_state_keys: std::sync::Mutex::new(HashMap::new()),
            fetch_closed_txs_sem: Arc::new(Semaphore::new(FETCH_CLOSED_TXS_CONCURRENCY)),
            hot_prewarm_sem: Arc::new(Semaphore::new(HOT_PREWARM_CONCURRENCY)),
            pending_closed_ledgers: std::sync::Mutex::new((0, std::collections::BTreeMap::new())),
            hot_hub_rpcs: std::sync::Mutex::new(HashMap::new()),
            recent_tx_hashes: Mutex::new(HashMap::new()),
            banned_ips: Mutex::new(HashMap::new()),
            proof_rr: AtomicUsize::new(0),
            discovered_peers: Mutex::new(VecDeque::new()),
            cached_unl: RwLock::new(None),
            cached_health: RwLock::new(None),
            edge_verifier: RwLock::new(edge_verifier),
            verified_fee_cache: std::sync::Mutex::new(None),
            live_fee_cache: RwLock::new(None),
            live_fee_refresh_lock: Mutex::new(()),
            recent_headers: RwLock::new(VecDeque::new()),
            recent_validations: RwLock::new(VecDeque::new()),
            latest_ledger_seq: AtomicU64::new(0),
            active_clients: AtomicUsize::new(0),
            compact_clients: AtomicUsize::new(0),
            mesh_clients: AtomicUsize::new(0),
            rpc_stream_subscribers: AtomicUsize::new(0),
            active_path_find_subs: std::sync::Mutex::new(HashMap::new()),
            active_path_find_total: AtomicUsize::new(0),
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
            hub_rpc_sem: Arc::new(Semaphore::new(16)),
            heavy_hub_sem: Arc::new(Semaphore::new(8)),
            hub_read_cache: RwLock::new(rpc::HubReadCache::new()),
            hub_read_inflight: std::sync::Mutex::new(HashMap::new()),
            hub_inflight_gen: AtomicU64::new(1),
            ws_outbound_byte_sem: Arc::new(Semaphore::new(WS_GLOBAL_OUTBOUND_MAX_BYTES)),
            ws_stream_byte_sem: Arc::new(Semaphore::new(WS_GLOBAL_STREAM_MAX_BYTES)),
            cheap_rpc_cache: std::sync::RwLock::new(None),
            inflight_per_ip: std::sync::Mutex::new(HashMap::new()),
            rpc_http: reqwest::Client::builder()
                .timeout(Duration::from_secs(8))
                .build()
                .unwrap(),
            lakehouse: None,
            vpn_exit: vpn::VpnExitState::new(vpn::VpnExitConfig::default()),
            started_at: Instant::now(),
        });

        // 1. Oversized tx_blob (>7 KiB) rejected
        let oversized = "aa".repeat(7 * 1024 + 1);
        match handle_submit_tx(&state, "1".into(), oversized).await {
            ServerMsg::SubmitRes { error: Some(e), .. } => assert!(e.contains("size limit"), "{e}"),
            other => panic!("expected size limit error, got {other:?}"),
        }

        // Helper to build an AccountSet tx
        let sk = SecretKey::random();
        let pk = sk.derive_public_key(KeyType::Ed25519).unwrap();
        let acct = xrpl_crypto::AccountId::from_public_key(pk.as_bytes());

        let make_base = |fee_drops: u64| {
            let mut obj = xrpl_codec::STObject::new();
            obj.set_u16(
                sf::TRANSACTION_TYPE,
                xrpl_codec::TransactionType::AccountSet as u16,
            )
            .unwrap();
            obj.set_account(sf::ACCOUNT, acct).unwrap();
            obj.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(fee_drops).unwrap())
                .unwrap();
            obj.set_u32(sf::SEQUENCE, 1).unwrap();
            obj
        };

        // 2. Zero fee rejected
        let mut tx_zero_fee = make_base(0);
        xrpl_codec::sign::sign_transaction(&mut tx_zero_fee, &pk, &sk).unwrap();
        let blob_zero_fee = hex::encode(xrpl_codec::serialize(&tx_zero_fee).unwrap());
        match handle_submit_tx(&state, "2".into(), blob_zero_fee).await {
            ServerMsg::SubmitRes { error: Some(e), .. } => {
                assert!(e.contains("positive XRP drops"), "{e}")
            }
            other => panic!("expected positive fee error, got {other:?}"),
        }

        // 3. Empty Signers array rejected
        let mut tx_empty_signers = make_base(12);
        tx_empty_signers
            .set_vl(sf::SIGNING_PUB_KEY, Vec::new())
            .unwrap();
        tx_empty_signers
            .insert(
                sf::SIGNERS,
                xrpl_codec::STValue::Array(xrpl_codec::STArray(Vec::new())),
            )
            .unwrap();
        let blob_empty_signers = hex::encode(xrpl_codec::serialize(&tx_empty_signers).unwrap());
        match handle_submit_tx(&state, "3".into(), blob_empty_signers).await {
            ServerMsg::SubmitRes { error: Some(e), .. } => {
                assert!(e.contains("empty Signers"), "{e}")
            }
            other => panic!("expected empty Signers error, got {other:?}"),
        }

        // 4. Forged signature rejected
        let mut tx_forged = make_base(12);
        xrpl_codec::sign::sign_transaction(&mut tx_forged, &pk, &sk).unwrap();
        let mut bad_sig = tx_forged.get_vl(&sf::TXN_SIGNATURE).unwrap().to_vec();
        bad_sig[0] ^= 0xFF;
        tx_forged.set_vl(sf::TXN_SIGNATURE, bad_sig).unwrap();
        let blob_forged = hex::encode(xrpl_codec::serialize(&tx_forged).unwrap());
        match handle_submit_tx(&state, "4".into(), blob_forged).await {
            ServerMsg::SubmitRes { error: Some(e), .. } => {
                assert!(e.contains("invalid transaction signature"), "{e}")
            }
            other => panic!("expected invalid signature error, got {other:?}"),
        }

        // 5. Valid signed tx with 0 peers returns no-peers error and does NOT poison recent_tx_hashes
        let mut tx_valid = make_base(12);
        xrpl_codec::sign::sign_transaction(&mut tx_valid, &pk, &sk).unwrap();
        let blob_valid = hex::encode(xrpl_codec::serialize(&tx_valid).unwrap());
        match handle_submit_tx(&state, "5".into(), blob_valid.clone()).await {
            ServerMsg::SubmitRes { error: Some(e), .. } => {
                assert!(e.contains("no connected XRPL peers"), "{e}")
            }
            other => panic!("expected no-peers error, got {other:?}"),
        }
        assert!(state.recent_tx_hashes.lock().await.is_empty());
        // Retrying should still hit no-peers rather than duplicate
        match handle_submit_tx(&state, "6".into(), blob_valid).await {
            ServerMsg::SubmitRes { error: Some(e), .. } => {
                assert!(e.contains("no connected XRPL peers"), "{e}")
            }
            other => panic!("expected no-peers error on retry, got {other:?}"),
        }
    }

    #[test]
    fn tx_stream_event_includes_close_time_iso_ctid_and_engine_result_message() {
        let raw_txs = vec![
            serde_json::json!({
                "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                "Destination": "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
                "TransactionType": "Payment",
                "Amount": "1000000",
                "hash": "AA".repeat(32),
                "metaData": {
                    "TransactionIndex": 5,
                    "TransactionResult": "tesSUCCESS"
                }
            }),
            serde_json::json!({
                "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                "TransactionType": "Payment",
                "Amount": "999999999999",
                "hash": "BB".repeat(32),
                "metaData": {
                    "TransactionIndex": 12,
                    "TransactionResult": "tecUNFUNDED_PAYMENT"
                }
            }),
        ];
        // Mainnet (network_id = 0)
        let batch = parse_validated_ledger_txs(
            0x05F5_E100,
            "11".repeat(32),
            850_181_025, // 2026-12-10T01:23:45Z
            0,
            &raw_txs,
        );
        assert_eq!(batch.txs.len(), 2);

        let ev_v1 = build_tx_stream_event(&batch, &batch.txs[0], 1);
        assert_eq!(ev_v1["type"], "transaction");
        assert_eq!(ev_v1["close_time_iso"], "2026-12-10T01:23:45Z");
        assert_eq!(ev_v1["ctid"], "C5F5E10000050000");
        assert_eq!(ev_v1["engine_result"], "tesSUCCESS");
        assert_eq!(ev_v1["engine_result_code"], 0);
        assert_eq!(
            ev_v1["engine_result_message"],
            "The transaction was applied. Only final in a validated ledger."
        );

        let ev_v2 = build_tx_stream_event(&batch, &batch.txs[1], 2);
        assert_eq!(ev_v2["type"], "transaction");
        assert_eq!(ev_v2["close_time_iso"], "2026-12-10T01:23:45Z");
        assert_eq!(ev_v2["ctid"], "C5F5E100000C0000");
        assert_eq!(ev_v2["engine_result"], "tecUNFUNDED_PAYMENT");
        assert_eq!(ev_v2["engine_result_code"], 104);
        assert_eq!(
            ev_v2["engine_result_message"],
            "Insufficient XRP balance to send."
        );

        // Non-zero network_id (testnet = 1)
        let testnet_batch =
            parse_validated_ledger_txs(0x0012_3456, "22".repeat(32), 850_181_025, 1, &raw_txs[..1]);
        let ev_testnet = build_tx_stream_event(&testnet_batch, &testnet_batch.txs[0], 1);
        assert_eq!(ev_testnet["ctid"], "C012345600050001");
    }

    #[test]
    fn ledger_closed_event_includes_network_id_and_omits_fee_ref() {
        let ev_main = build_ledger_closed_event(
            95_000_000,
            "AB".repeat(32),
            850_181_025,
            VerifiedFeeSettings::default(),
            42,
            0,
            "32570-95000000".to_owned(),
        );
        assert_eq!(ev_main["type"], "ledgerClosed");
        assert_eq!(ev_main["network_id"], 0);
        assert_eq!(ev_main["fee_base"], 10);
        assert!(ev_main.get("fee_ref").is_none());

        let ev_test = build_ledger_closed_event(
            1_000,
            "CD".repeat(32),
            850_181_025,
            VerifiedFeeSettings::default(),
            7,
            1,
            "1-1000".to_owned(),
        );
        assert_eq!(ev_test["network_id"], 1);
        assert!(ev_test.get("fee_ref").is_none());
    }

    #[test]
    fn origin_allowlist_fails_closed_on_non_utf8_empty_or_duplicate_origin() {
        let allowed = vec!["https://light.lukejudges.com".to_owned()];

        // Absent Origin (non-browser client) is allowed.
        let empty_hdrs = HeaderMap::new();
        assert!(is_origin_allowed(&empty_hdrs, &allowed));

        // Valid allowlisted Origin is allowed.
        let mut ok_hdrs = HeaderMap::new();
        ok_hdrs.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://light.lukejudges.com/"),
        );
        assert!(is_origin_allowed(&ok_hdrs, &allowed));

        // Non-UTF8 Origin header MUST fail closed (not treated as absent).
        let mut non_utf8 = HeaderMap::new();
        non_utf8.insert(
            header::ORIGIN,
            HeaderValue::from_bytes(&[0xFF, 0xFE]).unwrap(),
        );
        assert!(!is_origin_allowed(&non_utf8, &allowed));

        // Duplicate Origin headers MUST fail closed.
        let mut dup_hdrs = HeaderMap::new();
        dup_hdrs.append(
            header::ORIGIN,
            HeaderValue::from_static("https://light.lukejudges.com"),
        );
        dup_hdrs.append(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert!(!is_origin_allowed(&dup_hdrs, &allowed));

        // Empty Origin header MUST fail closed.
        let mut blank_hdrs = HeaderMap::new();
        blank_hdrs.insert(header::ORIGIN, HeaderValue::from_static("   "));
        assert!(!is_origin_allowed(&blank_hdrs, &allowed));
    }

    async fn build_test_app_state(rpc_fallbacks: Vec<String>) -> Arc<AppState> {
        let mut cfg = parse_args_from(std::iter::empty::<&str>()).unwrap();
        cfg.rpc_fallbacks = rpc_fallbacks;
        build_test_app_state_with_cfg(cfg).await
    }

    async fn build_test_app_state_with_cfg(cfg: CliConfig) -> Arc<AppState> {
        let node_sk = NodePrivateKey::from_secret_key(SecretKey::random());
        let node_pk = node_sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let overlay_cfg = OverlayConfig::new(node_pk, node_sk, "127.0.0.1:0".parse().unwrap());
        let (overlay, _rx) = OverlayManager::start(overlay_cfg).await.unwrap();
        let (broadcast_tx, _) = broadcast::channel::<BroadcastItem>(16);
        let edge_verifier = LightVerifier::new(&cfg.publisher_key).unwrap();
        Arc::new(AppState {
            config: cfg.clone(),
            overlay,
            broadcast_tx,
            pending_proofs: std::sync::Mutex::new(HashMap::new()),
            cookie_to_proof: std::sync::Mutex::new(HashMap::new()),
            peer_model: std::sync::Mutex::new(PeerDecisionModel::new()),
            next_cookie: AtomicU64::new(1),
            cookie_secret: 0x1234_5678,
            proof_cache: RwLock::new(ProofCache::new()),
            proof_neg_cache: RwLock::new(HashMap::new()),
            hot_state_keys: std::sync::Mutex::new(HashMap::new()),
            fetch_closed_txs_sem: Arc::new(Semaphore::new(FETCH_CLOSED_TXS_CONCURRENCY)),
            hot_prewarm_sem: Arc::new(Semaphore::new(HOT_PREWARM_CONCURRENCY)),
            pending_closed_ledgers: std::sync::Mutex::new((0, std::collections::BTreeMap::new())),
            hot_hub_rpcs: std::sync::Mutex::new(HashMap::new()),
            recent_tx_hashes: Mutex::new(HashMap::new()),
            banned_ips: Mutex::new(HashMap::new()),
            proof_rr: AtomicUsize::new(0),
            discovered_peers: Mutex::new(VecDeque::new()),
            cached_unl: RwLock::new(None),
            cached_health: RwLock::new(None),
            edge_verifier: RwLock::new(edge_verifier),
            verified_fee_cache: std::sync::Mutex::new(None),
            live_fee_cache: RwLock::new(None),
            live_fee_refresh_lock: Mutex::new(()),
            recent_headers: RwLock::new(VecDeque::new()),
            recent_validations: RwLock::new(VecDeque::new()),
            latest_ledger_seq: AtomicU64::new(0),
            active_clients: AtomicUsize::new(0),
            compact_clients: AtomicUsize::new(0),
            mesh_clients: AtomicUsize::new(0),
            rpc_stream_subscribers: AtomicUsize::new(0),
            active_path_find_subs: std::sync::Mutex::new(HashMap::new()),
            active_path_find_total: AtomicUsize::new(0),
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
            hub_read_cache: RwLock::new(rpc::HubReadCache::new()),
            hub_read_inflight: std::sync::Mutex::new(HashMap::new()),
            hub_inflight_gen: AtomicU64::new(1),
            ws_outbound_byte_sem: Arc::new(Semaphore::new(WS_GLOBAL_OUTBOUND_MAX_BYTES)),
            ws_stream_byte_sem: Arc::new(Semaphore::new(WS_GLOBAL_STREAM_MAX_BYTES)),
            cheap_rpc_cache: std::sync::RwLock::new(None),
            inflight_per_ip: std::sync::Mutex::new(HashMap::new()),
            rpc_http: reqwest::Client::builder()
                .timeout(Duration::from_secs(8))
                .build()
                .unwrap(),
            lakehouse: None,
            vpn_exit: vpn::VpnExitState::new(vpn::VpnExitConfig::default()),
            started_at: Instant::now(),
        })
    }

    #[tokio::test]
    async fn fetch_closed_ledger_txs_rejects_unvalidated_mismatched_hash_and_oversized_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let quorum_hash = "AA".repeat(32);
        let wrong_hash = "BB".repeat(32);

        // 1) Attempt 1 returns validated:false; attempt 2 returns validated:true + matching hash.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let qh_srv = quorum_hash.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let n = hits_srv.fetch_add(1, Ordering::Relaxed);
                let qh = qh_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let body = if n == 0 {
                        format!(
                            r#"{{"result":{{"status":"success","validated":false,"ledger_hash":"{qh}","ledger":{{"ledger_hash":"{qh}","transactions":[]}}}}}}"#
                        )
                    } else {
                        format!(
                            r#"{{"result":{{"status":"success","validated":true,"ledger_hash":"{}","ledger":{{"ledger_hash":"{qh}","transactions":[]}}}}}}"#,
                            qh.to_ascii_lowercase()
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let state = build_test_app_state(vec![format!("http://{addr}")]).await;
        let got = fetch_closed_ledger_txs(&state, 95_000_000, &quorum_hash, 850_000_000).await;
        assert!(
            got.is_some(),
            "attempt 2 with validated:true and matching hash must succeed"
        );
        assert_eq!(
            hits.load(Ordering::Relaxed),
            2,
            "attempt 1 with validated:false must be rejected and retried"
        );
        srv.abort();

        // 2) Mismatched ledger_hash on all attempts must return None.
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let wh_srv = wrong_hash.clone();
        let srv2 = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener2.accept().await else {
                    break;
                };
                let wh = wh_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let body = format!(
                        r#"{{"result":{{"status":"success","validated":true,"ledger_hash":"{wh}","ledger":{{"ledger_hash":"{wh}","transactions":[]}}}}}}"#
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        let state2 = build_test_app_state(vec![format!("http://{addr2}")]).await;
        assert!(
            fetch_closed_ledger_txs(&state2, 95_000_000, &quorum_hash, 850_000_000)
                .await
                .is_none(),
            "mismatched ledger_hash must be rejected"
        );
        srv2.abort();

        // 3) Oversized response exceeding MAX_UPSTREAM_RPC_BODY_BYTES must return None.
        let listener3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr3 = listener3.local_addr().unwrap();
        let srv3 = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener3.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        rpc::MAX_UPSTREAM_RPC_BODY_BYTES + 1
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        let state3 = build_test_app_state(vec![format!("http://{addr3}")]).await;
        assert!(
            fetch_closed_ledger_txs(&state3, 95_000_000, &quorum_hash, 850_000_000)
                .await
                .is_none(),
            "oversized body must be rejected"
        );
        srv3.abort();
    }

    #[test]
    fn extract_bearer_token_handles_case_insensitive_scheme_and_metrics_ip_handles_v4_mapped() {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("BEARER tok123"),
        );
        assert_eq!(extract_bearer_token(&h), Some("tok123"));

        let mut h_empty = HeaderMap::new();
        h_empty.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer   "));
        assert_eq!(extract_bearer_token(&h_empty), None);

        let mapped_lo: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let mapped_pub: IpAddr = "::ffff:8.8.8.8".parse().unwrap();
        let empty = HeaderMap::new();
        assert!(status::is_metrics_access_allowed(&empty, mapped_lo));
        assert!(!status::is_metrics_access_allowed(&empty, mapped_pub));
    }

    #[tokio::test]
    async fn ws_path_find_subscription_caps_and_isolation_from_tx_stream_subscribers() {
        let state = build_test_app_state(vec![]).await;
        let ip1: IpAddr = "203.0.113.10".parse().unwrap();

        // Per-IP cap (MAX_WS_PATH_FIND_PER_IP = 2) enforced.
        for _ in 0..MAX_WS_PATH_FIND_PER_IP {
            assert!(state.try_acquire_path_find_sub(ip1));
        }
        assert!(
            !state.try_acquire_path_find_sub(ip1),
            "exceeding MAX_WS_PATH_FIND_PER_IP must be rejected"
        );
        // Active path_find subscriptions must NOT increment rpc_stream_subscribers.
        assert_eq!(
            state.rpc_stream_subscribers.load(Ordering::Relaxed),
            0,
            "path_find subscriptions must not trigger tx stream subscriber accounting"
        );

        // Global cap (MAX_WS_PATH_FIND_GLOBAL = 16) enforced across distinct IPs.
        let mut acquired_ips = vec![ip1; MAX_WS_PATH_FIND_PER_IP];
        for i in 1..=20u8 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, i));
            while state.try_acquire_path_find_sub(ip) {
                acquired_ips.push(ip);
            }
        }
        assert_eq!(acquired_ips.len(), MAX_WS_PATH_FIND_GLOBAL);
        assert_eq!(
            state.active_path_find_total.load(Ordering::Relaxed),
            MAX_WS_PATH_FIND_GLOBAL
        );

        // Release all and verify clean zero state.
        for ip in acquired_ips {
            state.release_path_find_sub(ip);
        }
        assert_eq!(state.active_path_find_total.load(Ordering::Relaxed), 0);
        assert!(state.try_acquire_path_find_sub(ip1));
        state.release_path_find_sub(ip1);
    }

    #[tokio::test]
    async fn static_handler_streams_with_bounded_concurrency_and_returns_503_when_saturated() {
        let dir = std::env::temp_dir().join(format!(
            "xrpl-light-relay-static-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Multi-chunk file (> STATIC_STREAM_CHUNK_BYTES = 16 KiB) to verify streaming chunks.
        let payload: Vec<u8> = (0..(STATIC_STREAM_CHUNK_BYTES * 3 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        std::fs::write(dir.join("app.wasm"), &payload).unwrap();

        let mut cfg = parse_args_from(std::iter::empty::<&str>()).unwrap();
        cfg.static_dir = Some(dir.clone());
        let state = build_test_app_state_with_cfg(cfg).await;

        let sem = Arc::new(Semaphore::new(1));
        let uri: Uri = "/app.wasm".parse().unwrap();

        let ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        // First response acquires the sole permit and holds it until body is drained/dropped.
        let resp1 =
            static_handler_with_sem(uri.clone(), ip, Arc::clone(&state), Arc::clone(&sem)).await;
        assert_eq!(resp1.status(), StatusCode::OK);
        assert_eq!(
            resp1.headers().get(header::CONTENT_LENGTH).unwrap(),
            &payload.len().to_string()
        );
        assert_eq!(sem.available_permits(), 0);

        // Concurrent request while resp1 stream is still open must get 503 Service Unavailable.
        let resp2 =
            static_handler_with_sem(uri.clone(), ip, Arc::clone(&state), Arc::clone(&sem)).await;
        assert_eq!(resp2.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Drain resp1 body and verify exact streamed bytes and permit release.
        let body = axum::body::to_bytes(resp1.into_body(), payload.len() + 1024)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), payload.as_slice());
        assert_eq!(sem.available_permits(), 1);

        // Subsequent request succeeds once permit is released.
        let resp3 = static_handler_with_sem(uri, ip, state, sem).await;
        assert_eq!(resp3.status(), StatusCode::OK);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unl_refresh_clears_cached_unl_after_publisher_key_revocation() {
        use xrpl_codec::{serialize, serialize_for_signing, sf, STObject, STValue};
        use xrpl_crypto::keys::{KeyType, NodePrivateKey, NodePublicKey};
        use xrpl_crypto::HashPrefix;

        let make_kp = |seed_byte: u8| -> (NodePrivateKey, NodePublicKey) {
            let sk = NodePrivateKey::from_bytes([seed_byte; 32]);
            let pk = sk.derive_public_key(KeyType::Ed25519).unwrap();
            (sk, pk)
        };
        let make_manifest = |master_sk: &NodePrivateKey,
                             master_pk: &NodePublicKey,
                             signing: Option<(&NodePrivateKey, &NodePublicKey)>,
                             sequence: u32|
         -> Vec<u8> {
            let mut obj = STObject::new();
            obj.insert(sf::SEQUENCE, STValue::UInt32(sequence)).unwrap();
            obj.insert(sf::PUBLIC_KEY, STValue::Vl(master_pk.as_bytes().to_vec()))
                .unwrap();
            if let Some((_, spk)) = signing {
                obj.insert(sf::SIGNING_PUB_KEY, STValue::Vl(spk.as_bytes().to_vec()))
                    .unwrap();
            }
            let payload = serialize_for_signing(&obj).unwrap();
            let master_sig = master_sk
                .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&payload])
                .unwrap();
            obj.insert(sf::MASTER_SIGNATURE, STValue::Vl(master_sig.0))
                .unwrap();
            if let Some((ssk, _)) = signing {
                let sig = ssk
                    .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&payload])
                    .unwrap();
                obj.insert(sf::SIGNATURE, STValue::Vl(sig.0)).unwrap();
            }
            serialize(&obj).unwrap()
        };
        let make_unl = |pub_m: (&NodePrivateKey, &NodePublicKey),
                        pub_e: Option<(&NodePrivateKey, &NodePublicKey)>,
                        manifest_seq: u32,
                        unl_seq: u32,
                        val_pk: &NodePublicKey|
         -> String {
            let manifest_b64 = openssl::base64::encode_block(&make_manifest(
                pub_m.0,
                pub_m.1,
                pub_e,
                manifest_seq,
            ));
            let blob_json = serde_json::json!({
                "sequence": unl_seq,
                "effective": 100,
                "expiration": 500,
                "validators": [{
                    "validation_public_key": hex::encode(val_pk.as_bytes()).to_uppercase(),
                }],
            })
            .to_string();
            let sig_hex = match pub_e {
                Some((ssk, _)) => {
                    hex::encode(ssk.sign(KeyType::Ed25519, blob_json.as_bytes()).unwrap().0)
                        .to_uppercase()
                }
                None => "00".repeat(64),
            };
            serde_json::json!({
                "public_key": hex::encode(pub_m.1.as_bytes()).to_uppercase(),
                "manifest": manifest_b64,
                "blob": openssl::base64::encode_block(blob_json.as_bytes()),
                "signature": sig_hex,
                "version": 1,
            })
            .to_string()
        };

        let pub_m = make_kp(11);
        let pub_e = make_kp(12);
        let val_m = make_kp(13);

        let cfg = parse_args_from(std::iter::empty::<&str>()).unwrap();
        let state = build_test_app_state_with_cfg(cfg).await;
        *state.edge_verifier.write().await =
            LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();

        let valid_unl = make_unl(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            2,
            10,
            &val_m.1,
        );
        assert!(apply_fetched_unl(&state, valid_unl, 200).await);
        assert_eq!(state.edge_verifier.read().await.unl_count(), 1);
        let ok_resp = status::unl_handler(
            HeaderMap::new(),
            ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12345))),
            State(Arc::clone(&state)),
        )
        .await;
        assert_eq!(ok_resp.status(), StatusCode::OK);

        // Master-signed publisher revocation (Sequence = 0xFFFFFFFF, no signing key)
        // must clear both edge_verifier and cached_unl so GET /unl stops serving stale UNL.
        let revoke_unl = make_unl((&pub_m.0, &pub_m.1), None, u32::MAX, 11, &val_m.1);
        assert!(!apply_fetched_unl(&state, revoke_unl, 200).await);
        assert_eq!(state.edge_verifier.read().await.unl_count(), 0);
        assert!(state.cached_unl.read().await.is_none());

        let revoked_resp = status::unl_handler(
            HeaderMap::new(),
            ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 12345))),
            State(Arc::clone(&state)),
        )
        .await;
        assert_eq!(revoked_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            revoked_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
    }

    #[test]
    fn rate_limit_map_fixed_size_sliding_window_prevents_oom() {
        let mut rl = RateLimitMap::new();
        let start = Instant::now();
        let window = Duration::from_secs(60);

        // Verify O(1) fixed-size bucket struct (<= 48 bytes, zero per-request heap allocation).
        assert!(
            std::mem::size_of::<RateLimitBucket>() <= 48,
            "RateLimitBucket grew too large: {} bytes",
            std::mem::size_of::<RateLimitBucket>()
        );

        let ip0 = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000));
        for _ in 0..3000 {
            assert!(rl.check_at(ip0, 3000, window, start));
        }
        assert!(
            !rl.check_at(ip0, 3000, window, start),
            "3,001st call within window must be rejected"
        );

        // Fill all 16,384 buckets (0x0a00_0001 .. 0x0a00_3fff).
        for i in 1..MAX_RATE_LIMIT_IPS as u32 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            assert!(rl.check_at(ip, 3000, window, start));
        }
        assert_eq!(rl.len(), MAX_RATE_LIMIT_IPS);

        // Past 60s window: interpolation allows new calls; after 2x window full budget resets.
        let after_one_window = start + Duration::from_secs(61);
        assert!(rl.check_at(ip0, 3000, window, after_one_window));
        let after_two_windows = start + Duration::from_secs(121);
        for _ in 0..3000 {
            assert!(rl.check_at(ip0, 3000, window, after_two_windows));
        }
        assert!(!rl.check_at(ip0, 3000, window, after_two_windows));
    }

    #[tokio::test]
    async fn out_of_order_quorum_header_does_not_regress_tip_or_cheap_cache() {
        let (state, _rx) = crate::peers::tests::make_test_relay_state(vec![], 4).await;
        let make_hdr_frame = |seq: u32, hash_byte: u8| -> (Hash256, Arc<Vec<u8>>) {
            let mut raw = vec![0u8; 118];
            raw[0..4].copy_from_slice(&seq.to_be_bytes());
            raw[112..116].copy_from_slice(&700_000_000u32.to_be_bytes());
            let mut frame = Vec::with_capacity(119);
            frame.push(BIN_TAG_LEDGER_HEADER);
            frame.extend_from_slice(&raw);
            (Hash256([hash_byte; 32]), Arc::new(frame))
        };

        let (h101, f101) = make_hdr_frame(101, 0xA1);
        let (h100, f100) = make_hdr_frame(100, 0xA0);

        state.record_quorum_header(h101, 101, f101).await;
        // Out-of-order late header 100 arrives after 101.
        state.record_quorum_header(h100, 100, f100).await;

        let (tip_hash, tip_seq, _) = rpc::latest_quorum_ledger_info(&state)
            .await
            .expect("quorum tip must exist");
        assert_eq!(tip_seq, 101, "late header 100 must not regress tip");
        assert_eq!(tip_hash, h101);

        let snap = rpc::refresh_cheap_rpc_snapshot(&state).await;
        assert!(snap.is_some());
        let hit = rpc::try_sync_ws_cheap_cache(
            &state,
            "ledger_closed",
            &serde_json::json!({ "id": 7, "command": "ledger_closed" }),
        );
        assert!(
            hit.is_some(),
            "try_sync_ws_cheap_cache must hit when tip_seq == 101"
        );

        // Fill recent_headers to capacity (seq 200..232); a stale header older than front (199)
        // must be ignored rather than repeatedly treated as new.
        for s in 200u32..(200 + RECENT_HEADERS_CAPACITY as u32) {
            let (h, f) = make_hdr_frame(s, (s & 0xFF) as u8);
            state.record_quorum_header(h, s, f).await;
        }
        let front_before = state
            .recent_headers
            .read()
            .await
            .front()
            .map(|(_, s, _)| *s);
        assert_eq!(front_before, Some(200));
        let (h_stale, f_stale) = make_hdr_frame(199, 0xEE);
        state.record_quorum_header(h_stale, 199, f_stale).await;
        let guard = state.recent_headers.read().await;
        assert_eq!(guard.len(), RECENT_HEADERS_CAPACITY);
        assert_eq!(guard.front().map(|(_, s, _)| *s), Some(200));
        assert!(!guard.iter().any(|(h, _, _)| *h == h_stale));
    }

    #[test]
    fn proof_cache_enforces_byte_budget_with_incremental_eviction() {
        let budget = 16 * 1024 * 1024;
        let mut cache = ProofCache::with_limits(budget, PROOF_CACHE_CAPACITY);
        let hot_key = (
            Hash256([0xFF; 32]),
            Hash256([0xEE; 32]),
            TMLedgerMapType::LmAccountState,
        );

        for i in 0u32..1000 {
            let mut lh = [0u8; 32];
            lh[0..4].copy_from_slice(&i.to_be_bytes());
            let key = (
                Hash256(lh),
                Hash256([1u8; 32]),
                TMLedgerMapType::LmAccountState,
            );
            let resp = TMProofPathResponse {
                key: key.1,
                ledger_hash: key.0,
                map_type: TMLedgerMapType::LmAccountState,
                ledger_header: Some(vec![0u8; 118]),
                path: vec![vec![0xABu8; 64 * 1024]],
                error: None,
            };
            cache.insert(key, resp);
            assert!(
                cache.total_bytes() <= budget,
                "proof cache exceeded 16 MiB budget: {}",
                cache.total_bytes()
            );
            if i == 990 {
                cache.insert(
                    hot_key,
                    TMProofPathResponse {
                        key: hot_key.1,
                        ledger_hash: hot_key.0,
                        map_type: TMLedgerMapType::LmAccountState,
                        ledger_header: Some(vec![0u8; 118]),
                        path: vec![vec![0xCDu8; 1024]],
                        error: None,
                    },
                );
            }
        }
        assert!(cache.total_bytes() <= budget);
        assert!(
            cache.get(&hot_key).is_some(),
            "recently inserted hot key must remain resident after incremental eviction"
        );
    }

    #[test]
    fn validated_ledger_txs_shares_preserialized_events_and_bounds_stream_bytes() {
        let raw_txs: Vec<serde_json::Value> = (0..100)
            .map(|i| {
                serde_json::json!({
                    "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                    "Destination": "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
                    "TransactionType": "Payment",
                    "Amount": "1000000",
                    "Fee": "12",
                    "Sequence": i + 1,
                    "hash": format!("{i:064X}"),
                    "metaData": {
                        "TransactionResult": "tesSUCCESS",
                        "TransactionIndex": i,
                    }
                })
            })
            .collect();
        let batch = Arc::new(parse_validated_ledger_txs(
            95_000_000,
            "AA".repeat(32),
            700_000_000,
            0,
            &raw_txs,
        ));
        assert_eq!(batch.txs.len(), 100);
        // Multiple subscribers share the exact same Arc<str> allocation without re-serializing.
        let sub1 = Arc::clone(batch.txs[0].event_for_api_version(1));
        let sub2 = Arc::clone(batch.txs[0].event_for_api_version(1));
        assert!(Arc::ptr_eq(&sub1, &sub2));
        let sub1_v2 = Arc::clone(batch.txs[0].event_for_api_version(2));
        let sub2_v2 = Arc::clone(batch.txs[0].event_for_api_version(2));
        assert!(Arc::ptr_eq(&sub1_v2, &sub2_v2));

        // Outbound byte budget helper bounds concurrent queued bytes.
        let conn_sem = Arc::new(Semaphore::new(8 * 1024 * 1024));
        let global_sem = Arc::new(Semaphore::new(16 * 1024 * 1024));
        let p1 = try_acquire_ws_outbound_budget(&conn_sem, &global_sem, 6 * 1024 * 1024);
        assert!(p1.is_some());
        let p2 = try_acquire_ws_outbound_budget(&conn_sem, &global_sem, 6 * 1024 * 1024);
        assert!(
            p2.is_none(),
            "second 6 MiB reply must be shed on 8 MiB conn budget"
        );
        drop(p1);
        assert!(try_acquire_ws_outbound_budget(&conn_sem, &global_sem, 6 * 1024 * 1024).is_some());
    }

    #[tokio::test]
    async fn unl_and_health_enforce_bans_bandwidth_and_tcp_per_ip_cap() {
        let (state, _rx) = crate::peers::tests::make_test_relay_state(vec![], 4).await;
        let payload = r#"{"blob":"ok","signature":"deadbeef"}"#;
        *state.cached_unl.write().await = Some(axum::body::Bytes::from_static(payload.as_bytes()));

        let banned_ip = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 10));
        let good_ip = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 20));
        state.ban_ip(banned_ip, Duration::from_secs(60)).await;

        let unl_banned = status::unl_handler(
            HeaderMap::new(),
            ConnectInfo(SocketAddr::new(banned_ip, 4444)),
            State(Arc::clone(&state)),
        )
        .await;
        assert_eq!(unl_banned.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            unl_banned.headers().get(header::RETRY_AFTER).unwrap(),
            "120"
        );

        let health_banned = status::health_handler(
            HeaderMap::new(),
            ConnectInfo(SocketAddr::new(banned_ip, 4445)),
            State(Arc::clone(&state)),
        )
        .await;
        assert_eq!(health_banned.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            health_banned.headers().get(header::RETRY_AFTER).unwrap(),
            "120"
        );

        let before_bytes = state.bytes_served_total.load(Ordering::Relaxed);
        let unl_ok = status::unl_handler(
            HeaderMap::new(),
            ConnectInfo(SocketAddr::new(good_ip, 4446)),
            State(Arc::clone(&state)),
        )
        .await;
        assert_eq!(unl_ok.status(), StatusCode::OK);
        let after_bytes = state.bytes_served_total.load(Ordering::Relaxed);
        assert_eq!(after_bytes - before_bytes, payload.len() as u64);

        // Per-IP TCP connection cap: one IP hitting the cap must not starve a second IP.
        let tcp_counts = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(
                try_acquire_tcp_per_ip_permit(&tcp_counts, banned_ip, 4)
                    .expect("within per-IP cap"),
            );
        }
        assert!(
            try_acquire_tcp_per_ip_permit(&tcp_counts, banned_ip, 4).is_none(),
            "5th connection from same IP must be rejected"
        );
        assert!(
            try_acquire_tcp_per_ip_permit(&tcp_counts, good_ip, 4).is_some(),
            "second IP must still be accepted"
        );
    }
}
