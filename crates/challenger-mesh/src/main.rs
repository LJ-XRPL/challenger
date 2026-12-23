//! Challenger Mesh — Active health-prober & signed operator directory service.
//!
//! Serves the canonical `challenger-network-v1` directory at `GET /network.json`,
//! accepts Ed25519-signed operator registrations at `POST /register` (with strict
//! SSRF guards and anti-hijack key pinning), actively probes registered nodes in
//! the background, and exposes `/health` and private-only Prometheus `/metrics`.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, Hasher};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, DefaultBodyLimit, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use openssl::pkey::{Id, PKey};
use openssl::sign::Verifier;
use openssl::ssl::{ErrorCode, HandshakeError, SslConnector, SslMethod};
use serde::{Deserialize, Serialize};
use tokio::sync::{watch, Mutex, RwLock, Semaphore};
use tracing::{debug, info, warn};

const SCHEMA_VERSION: &str = "challenger-network-v1";
const LOCAL_WS_DEFAULT: &str = "ws://127.0.0.1:6006";
const NETWORK_JSON_TTL_SECS: u64 = 300;
const MAX_REGISTERED_NODES: usize = 256;
const REGISTER_BODY_CAP_BYTES: usize = 8 * 1024;
const MAX_TIMESTAMP_SKEW_SECS: u64 = 300;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
const PROBE_CYCLE_TIMEOUT: Duration = Duration::from_secs(10);
const PROBE_MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_PROBES: usize = 16;
const MAX_CONCURRENT_SEED_PROBES: usize = 8;
const MAX_NODES_PER_OPERATOR_KEY: usize = 8;
const MAX_NODES_PER_APEX_DOMAIN: usize = 8;
const EVICT_NEVER_HEALTHY_AFTER_SECS: u64 = 5 * 60;
const EVICT_UNHEALTHY_AFTER_SECS: u64 = 30 * 60;
const EVICT_STALE_SEEN_SECS: u64 = 60 * 60;
const REGISTER_RATE_LIMIT_WINDOW_SECS: u64 = 60;
const REGISTER_RATE_LIMIT_MAX_REQS: u32 = 20;
const REGISTER_RATE_LIMIT_MAX_IPS: usize = 4096;
const MAX_CAPABILITIES: usize = 16;
const MAX_CAPABILITY_LEN: usize = 48;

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
}

#[derive(Debug, Clone)]
struct Config {
    listen: SocketAddr,
    network: Network,
    seed_file: Option<PathBuf>,
    probe_interval_secs: u64,
}

impl Config {
    fn from_args<I: IntoIterator<Item = String>>(args: I) -> Result<Self, String> {
        let mut listen: SocketAddr = "127.0.0.1:8090"
            .parse()
            .map_err(|e| format!("invalid default listen addr: {e}"))?;
        let mut network = Network::Mainnet;
        let mut seed_file: Option<PathBuf> = None;
        let mut probe_interval_secs: u64 = 15;

        let mut iter = args.into_iter().skip(1);
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--listen" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--listen requires an address (e.g. 127.0.0.1:8090)".to_string())?;
                    listen = val
                        .parse()
                        .map_err(|e| format!("invalid --listen '{val}': {e}"))?;
                }
                "--network" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--network requires mainnet|testnet|devnet".to_string())?;
                    network = Network::parse(&val)?;
                }
                "--seed-file" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--seed-file requires a path".to_string())?;
                    seed_file = Some(PathBuf::from(val));
                }
                "--probe-interval-secs" => {
                    let val = iter
                        .next()
                        .ok_or_else(|| "--probe-interval-secs requires a positive integer".to_string())?;
                    let parsed: u64 = val
                        .parse()
                        .map_err(|e| format!("invalid --probe-interval-secs '{val}': {e}"))?;
                    if parsed == 0 {
                        return Err("--probe-interval-secs must be >= 1".to_string());
                    }
                    probe_interval_secs = parsed;
                }
                "-h" | "--help" => {
                    println!(
                        "challenger-mesh — Active health-prober & signed directory service\n\n\
                         USAGE:\n  challenger-mesh [OPTIONS]\n\n\
                         OPTIONS:\n  \
                         --listen <ADDR>                Listen address (default: 127.0.0.1:8090)\n  \
                         --network <mainnet|testnet|devnet>  XRPL network (default: mainnet)\n  \
                         --seed-file <PATH>             Optional JSON array of seed nodes\n  \
                         --probe-interval-secs <N>      Probe interval in seconds (default: 15)\n  \
                         -h, --help                     Print help"
                    );
                    std::process::exit(0);
                }
                other => {
                    return Err(format!("unknown argument '{other}' (use --help)"));
                }
            }
        }

        Ok(Self {
            listen,
            network,
            seed_file,
            probe_interval_secs,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct X402Pricing {
    pay_to: String,
    price_drops: u64,
    asset: String,
    facilitator_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MeshNode {
    id: String,
    url: String,
    ws_url: String,
    ready_url: String,
    health_url: String,
    kind: String,
    region: String,
    tier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    x402: Option<X402Pricing>,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub_key_hex: Option<String>,
    healthy: bool,
    peers: u64,
    clients: u64,
    latest_ledger_seq: u32,
    last_checked_at: u64,
    #[serde(skip)]
    is_seed: bool,
    #[serde(skip)]
    registered_at: u64,
    #[serde(skip)]
    last_healthy_at: u64,
    #[serde(skip)]
    unhealthy_since: Option<u64>,
    #[serde(skip)]
    last_signed_timestamp: u64,
    #[serde(skip)]
    url_generation: u64,
    #[serde(skip)]
    last_probe_attempt_at: u64,
    #[serde(skip)]
    last_probe_cycle: u64,
}

#[derive(Debug, Deserialize)]
struct SeedNodeInput {
    id: String,
    url: String,
    #[serde(default)]
    ws_url: Option<String>,
    #[serde(default)]
    ready_url: Option<String>,
    #[serde(default)]
    health_url: Option<String>,
    #[serde(default = "default_kind")]
    kind: String,
    #[serde(default = "default_region")]
    region: String,
    #[serde(default = "default_tier")]
    tier: String,
    #[serde(default)]
    x402: Option<X402Pricing>,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    pub_key_hex: Option<String>,
}

fn default_kind() -> String {
    "relay".to_string()
}

fn default_region() -> String {
    "eu-central".to_string()
}

fn default_tier() -> String {
    "free".to_string()
}

impl MeshNode {
    #[allow(clippy::too_many_arguments)]
    fn from_parts(
        id: String,
        url: String,
        kind: String,
        region: String,
        tier: String,
        x402: Option<X402Pricing>,
        capabilities: Vec<String>,
        pub_key_hex: Option<String>,
    ) -> Self {
        let base = url.trim_end_matches('/').to_string();
        let ws_base = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            base.clone()
        };
        let ws_url = if kind == "wallet-ws" {
            ws_base
        } else {
            format!("{ws_base}/ws")
        };
        let ready_url = format!("{base}/ready");
        let health_url = format!("{base}/health");
        Self {
            id,
            url: base,
            ws_url,
            ready_url,
            health_url,
            kind,
            region,
            tier,
            x402,
            capabilities,
            pub_key_hex,
            healthy: false,
            peers: 0,
            clients: 0,
            latest_ledger_seq: 0,
            last_checked_at: 0,
            is_seed: false,
            registered_at: now_unix_secs(),
            last_healthy_at: 0,
            unhealthy_since: Some(now_unix_secs()),
            last_signed_timestamp: 0,
            url_generation: 0,
            last_probe_attempt_at: 0,
            last_probe_cycle: 0,
        }
    }

    fn from_seed(seed: SeedNodeInput) -> Result<Self, String> {
        validate_https_seed_url(&seed.url)?;
        if let Some(ref pricing) = seed.x402 {
            validate_https_seed_url(&pricing.facilitator_url)?;
        }
        let mut node = Self::from_parts(
            seed.id,
            seed.url,
            seed.kind,
            seed.region,
            seed.tier,
            seed.x402,
            seed.capabilities,
            seed.pub_key_hex.map(|k| k.to_ascii_lowercase()),
        );
        node.is_seed = true;
        if let Some(ws) = seed.ws_url {
            node.ws_url = ws;
        }
        if let Some(ready) = seed.ready_url {
            validate_https_seed_url(&ready)?;
            node.ready_url = ready;
        }
        if let Some(health) = seed.health_url {
            validate_https_seed_url(&health)?;
            node.health_url = health;
        }
        Ok(node)
    }
}

fn default_seed_nodes() -> Vec<MeshNode> {
    let mut primary = MeshNode::from_parts(
        "eu-hetzner-primary".to_string(),
        "https://light.lukejudges.com".to_string(),
        "relay".to_string(),
        "eu-central".to_string(),
        "free".to_string(),
        None,
        vec![
            "validations".to_string(),
            "proofs".to_string(),
            "unl".to_string(),
            "submit".to_string(),
        ],
        None,
    );
    primary.is_seed = true;
    vec![primary]
}

fn load_seed_nodes(path: Option<&PathBuf>) -> Result<Vec<MeshNode>, String> {
    let Some(path) = path else {
        return Ok(default_seed_nodes());
    };
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read seed file {}: {e}", path.display()))?;
    let inputs: Vec<SeedNodeInput> = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse seed file {}: {e}", path.display()))?;
    let mut nodes = Vec::with_capacity(inputs.len());
    for input in inputs {
        nodes.push(MeshNode::from_seed(input)?);
    }
    Ok(nodes)
}

struct RegisterRateLimitTable {
    entries: HashMap<IpAddr, (u64, u32, u64)>,
    seq: u64,
}

struct AppState {
    network: Network,
    nodes: RwLock<HashMap<String, MeshNode>>,
    probe_cycles_total: AtomicU64,
    register_rate_limits: Mutex<RegisterRateLimitTable>,
    probe_tie_hasher: RandomState,
}

impl AppState {
    fn new(network: Network, seeds: Vec<MeshNode>) -> Self {
        let mut map = HashMap::with_capacity(seeds.len());
        for node in seeds {
            map.insert(node.id.clone(), node);
        }
        Self {
            network,
            nodes: RwLock::new(map),
            probe_cycles_total: AtomicU64::new(0),
            register_rate_limits: Mutex::new(RegisterRateLimitTable {
                entries: HashMap::new(),
                seq: 0,
            }),
            probe_tie_hasher: RandomState::new(),
        }
    }

    fn probe_tie_key(&self, cycle_seq: u64, id: &str) -> u64 {
        let mut hasher = self.probe_tie_hasher.build_hasher();
        cycle_seq.hash(&mut hasher);
        id.hash(&mut hasher);
        hasher.finish()
    }

    async fn check_register_rate_limit(&self, ip: IpAddr, now: u64) -> bool {
        let mut table = self.register_rate_limits.lock().await;
        table.seq = table.seq.wrapping_add(1);
        let seq = table.seq;

        if !table.entries.contains_key(&ip) && table.entries.len() >= REGISTER_RATE_LIMIT_MAX_IPS {
            table.entries.retain(|_, (window_start, _, _)| {
                now.saturating_sub(*window_start) < REGISTER_RATE_LIMIT_WINDOW_SECS
            });
            if table.entries.len() >= REGISTER_RATE_LIMIT_MAX_IPS {
                // Bounded LRU eviction: evict the oldest non-saturated bucket first so
                // an IP-rotation flood cannot lock out legitimate IPs or evict active
                // rate-limited attackers; fall back to oldest overall if all are saturated.
                let victim = table
                    .entries
                    .iter()
                    .filter(|(_, (_, count, _))| *count < REGISTER_RATE_LIMIT_MAX_REQS)
                    .min_by_key(|(_, (_, _, last_seq))| *last_seq)
                    .or_else(|| {
                        table
                            .entries
                            .iter()
                            .min_by_key(|(_, (_, _, last_seq))| *last_seq)
                    })
                    .map(|(k, _)| *k);
                if let Some(k) = victim {
                    table.entries.remove(&k);
                }
            }
        }
        let entry = table.entries.entry(ip).or_insert((now, 0, seq));
        if now.saturating_sub(entry.0) >= REGISTER_RATE_LIMIT_WINDOW_SECS {
            *entry = (now, 1, seq);
            true
        } else if entry.1 >= REGISTER_RATE_LIMIT_MAX_REQS {
            entry.2 = seq;
            false
        } else {
            entry.1 += 1;
            entry.2 = seq;
            true
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Deserialize)]
struct NetworkQuery {
    tier: Option<String>,
    region: Option<String>,
}

#[derive(Debug, Serialize)]
struct NetworkResponse {
    ok: bool,
    schema: &'static str,
    network: &'static str,
    generated_at: u64,
    ttl_secs: u64,
    local_ws_default: &'static str,
    nodes: Vec<MeshNode>,
}

async fn network_json_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<NetworkQuery>,
) -> Response {
    let mut nodes: Vec<MeshNode> = {
        let guard = state.nodes.read().await;
        guard
            .values()
            .filter(|n| {
                if let Some(ref tier) = query.tier {
                    if !n.tier.eq_ignore_ascii_case(tier) {
                        return false;
                    }
                }
                if let Some(ref region) = query.region {
                    if !n.region.eq_ignore_ascii_case(region) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect()
    };

    nodes.sort_by(|a, b| {
        b.healthy
            .cmp(&a.healthy)
            .then_with(|| b.latest_ledger_seq.cmp(&a.latest_ledger_seq))
            .then_with(|| a.id.cmp(&b.id))
    });

    let body = NetworkResponse {
        ok: true,
        schema: SCHEMA_VERSION,
        network: state.network.as_str(),
        generated_at: now_unix_secs(),
        ttl_secs: NETWORK_JSON_TTL_SECS,
        local_ws_default: LOCAL_WS_DEFAULT,
        nodes,
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=15, s-maxage=30"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );

    (StatusCode::OK, headers, Json(body)).into_response()
}

#[derive(Debug, Deserialize)]
struct RegisterRequest {
    id: String,
    url: String,
    region: String,
    kind: String,
    tier: String,
    #[serde(default)]
    x402: Option<X402Pricing>,
    #[serde(default)]
    capabilities: Vec<String>,
    pub_key_hex: String,
    timestamp: u64,
    sig_hex: String,
}

#[derive(Debug, Serialize)]
struct RegisterResponse {
    ok: bool,
    id: String,
    updated: bool,
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    ok: bool,
    error: String,
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (
        status,
        Json(ErrorResponse {
            ok: false,
            error: msg.into(),
        }),
    )
        .into_response()
}

#[derive(Serialize)]
struct CanonicalRegistrationPayload<'a> {
    v: &'static str,
    id: &'a str,
    url: &'a str,
    region: &'a str,
    kind: &'a str,
    tier: &'a str,
    capabilities: Vec<&'a str>,
    x402: Option<&'a X402Pricing>,
    timestamp: u64,
}

fn canonical_registration_message(req: &RegisterRequest) -> String {
    let mut capabilities: Vec<&str> = req.capabilities.iter().map(String::as_str).collect();
    capabilities.sort_unstable();
    let payload = CanonicalRegistrationPayload {
        v: "challenger-mesh-v2",
        id: &req.id,
        url: &req.url,
        region: &req.region,
        kind: &req.kind,
        tier: &req.tier,
        capabilities,
        x402: req.x402.as_ref(),
        timestamp: req.timestamp,
    };
    serde_json::to_string(&payload).expect("canonical registration payload serialization")
}

fn verify_ed25519_signature(
    pub_key_hex: &str,
    sig_hex: &str,
    message: &[u8],
) -> Result<(), String> {
    let pk_bytes =
        hex::decode(pub_key_hex).map_err(|_| "pub_key_hex must be valid hex".to_string())?;
    if pk_bytes.len() != 32 {
        return Err("pub_key_hex must decode to 32 bytes".to_string());
    }
    let sig_bytes =
        hex::decode(sig_hex).map_err(|_| "sig_hex must be valid hex".to_string())?;
    if sig_bytes.len() != 64 {
        return Err("sig_hex must decode to 64 bytes".to_string());
    }

    let pkey = PKey::public_key_from_raw_bytes(&pk_bytes, Id::ED25519)
        .map_err(|_| "invalid Ed25519 public key".to_string())?;
    let mut verifier = Verifier::new_without_digest(&pkey)
        .map_err(|_| "failed to initialize Ed25519 verifier".to_string())?;
    let valid = verifier
        .verify_oneshot(&sig_bytes, message)
        .map_err(|_| "Ed25519 signature verification error".to_string())?;
    if !valid {
        return Err("invalid Ed25519 signature".to_string());
    }
    Ok(())
}

fn validate_identifier(field: &str, val: &str, max_len: usize) -> Result<(), String> {
    if val.is_empty() || val.len() > max_len {
        return Err(format!("{field} must be 1..={max_len} characters"));
    }
    if !val
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(format!(
            "{field} may only contain ASCII letters, digits, '-', '_', '.'"
        ));
    }
    Ok(())
}

/// Checks whether an IP address is disallowed for outbound SSRF-protected URLs.
fn is_disallowed_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ssrf_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_ssrf_ipv4(mapped);
            }
            is_disallowed_ssrf_ipv6(v6)
        }
    }
}

fn is_disallowed_ssrf_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_unspecified()
        || o[0] == 0 // 0.0.0.0/8 "this network"
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // 192.0.2.0/24 TEST-NET-1
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // 198.51.100.0/24 TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // 203.0.113.0/24 TEST-NET-3
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

fn is_disallowed_ssrf_ipv6(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (seg[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
        || (seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32 documentation
        || (seg[0] == 0x2001 && seg[1] == 0x0000) // 2001::/32 Teredo
        || seg[0] == 0x2002 // 2002::/16 6to4
        || (seg[0] == 0x0064
            && seg[1] == 0xff9b
            && seg[2] == 0
            && seg[3] == 0
            && seg[4] == 0
            && seg[5] == 0) // 64:ff9b::/96 NAT64 well-known prefix
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001) // 64:ff9b:1::/48 NAT64 local-use prefix
        || seg[..6] == [0, 0, 0, 0, 0, 0] // ::/96 IPv4-compatible
}

/// Checks whether a client IP is allowed to access private endpoints such as `/metrics`.
fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_loopback_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_loopback_ipv4(mapped);
            }
            let seg = v6.segments();
            v6.is_loopback()
                || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

fn is_private_or_loopback_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 Tailscale/CGNAT
}

#[derive(Debug, Clone)]
struct ParsedHttpsUrl {
    host: String,
    port: u16,
    path_and_query: String,
}

fn is_reserved_core_domain(host_trimmed: &str) -> bool {
    host_trimmed == "challenger.sh"
        || host_trimmed.ends_with(".challenger.sh")
        || host_trimmed == "lukejudges.com"
        || host_trimmed.ends_with(".lukejudges.com")
}

fn parse_and_validate_https_url(url: &str) -> Result<ParsedHttpsUrl, String> {
    parse_and_validate_https_url_inner(url, false)
}

fn parse_and_validate_https_url_inner(
    url: &str,
    allow_core_domains: bool,
) -> Result<ParsedHttpsUrl, String> {
    if url.len() > 256 {
        return Err("url exceeds maximum length of 256 bytes".to_string());
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("url must not contain whitespace or control characters".to_string());
    }
    if url.contains('|') {
        return Err("url must not contain '|'".to_string());
    }
    if url.contains('?') || url.contains('#') {
        return Err("url must not contain query or fragment components".to_string());
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "url must use https:// scheme".to_string())?;

    let (authority, path_and_query) = match rest.find(['/', '?', '#']) {
        Some(idx) => {
            let (auth, tail) = rest.split_at(idx);
            let clean_tail = tail.split('#').next().unwrap_or("");
            let path = if clean_tail.is_empty() || clean_tail.starts_with('?') {
                format!("/{clean_tail}")
            } else {
                clean_tail.to_string()
            };
            (auth, path)
        }
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() {
        return Err("url missing host".to_string());
    }
    if authority.contains('@') {
        return Err("url must not contain userinfo".to_string());
    }

    let (host_raw, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed
            .find(']')
            .ok_or_else(|| "unclosed IPv6 bracket in url host".to_string())?;
        let ipv6_str = &bracketed[..close];
        let after = &bracketed[close + 1..];
        let port = if after.is_empty() {
            443u16
        } else if let Some(port_str) = after.strip_prefix(':') {
            let p: u16 = port_str
                .parse()
                .map_err(|_| "invalid port in url".to_string())?;
            if p == 0 {
                return Err("port 0 is not allowed".to_string());
            }
            p
        } else {
            return Err("invalid authority syntax after IPv6 literal".to_string());
        };
        (ipv6_str, port)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        let p: u16 = port_str
            .parse()
            .map_err(|_| "invalid port in url".to_string())?;
        if p == 0 {
            return Err("port 0 is not allowed".to_string());
        }
        (h, p)
    } else {
        (authority, 443u16)
    };

    if port != 443 {
        return Err("only port 443 is allowed".to_string());
    }

    if host_raw.is_empty() {
        return Err("url host must not be empty".to_string());
    }

    let host_lower = host_raw.to_ascii_lowercase();
    let host_trimmed = host_lower.trim_end_matches('.');
    if host_trimmed.is_empty() {
        return Err("url host is invalid".to_string());
    }

    if host_trimmed == "localhost"
        || host_trimmed == "ip6-localhost"
        || host_trimmed.ends_with(".localhost")
        || host_trimmed.ends_with(".local")
        || host_trimmed.ends_with(".internal")
        || host_trimmed.ends_with(".localdomain")
    {
        return Err(format!("disallowed host '{host_trimmed}'"));
    }

    if !allow_core_domains && is_reserved_core_domain(host_trimmed) {
        return Err(format!("disallowed core domain '{host_trimmed}'"));
    }

    if let Ok(ip) = host_trimmed.parse::<IpAddr>() {
        if is_disallowed_ssrf_ip(ip) {
            return Err(format!("disallowed IP address '{ip}'"));
        }
    } else {
        // Validate hostname syntax (labels of [a-z0-9-], no leading/trailing '-', at least one dot).
        if !host_trimmed.contains('.') {
            return Err("host must be a fully qualified domain name or public IP".to_string());
        }
        for label in host_trimmed.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(format!("invalid hostname '{host_trimmed}'"));
            }
        }
    }

    Ok(ParsedHttpsUrl {
        host: host_trimmed.to_string(),
        port,
        path_and_query,
    })
}

fn validate_https_public_url(url: &str) -> Result<(), String> {
    parse_and_validate_https_url(url).map(|_| ())
}

fn validate_https_seed_url(url: &str) -> Result<(), String> {
    parse_and_validate_https_url_inner(url, true).map(|_| ())
}

fn normalize_rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                IpAddr::V4(mapped)
            } else {
                let seg = v6.segments();
                IpAddr::V6(Ipv6Addr::new(seg[0], seg[1], seg[2], 0, 0, 0, 0, 0))
            }
        }
    }
}

fn extract_apex_domain(url: &str) -> Option<String> {
    let parsed = parse_and_validate_https_url_inner(url, true).ok()?;
    if parsed.host.parse::<IpAddr>().is_ok() {
        return Some(parsed.host);
    }
    let labels: Vec<&str> = parsed.host.split('.').collect();
    if labels.len() >= 2 {
        Some(format!(
            "{}.{}",
            labels[labels.len() - 2],
            labels[labels.len() - 1]
        ))
    } else {
        Some(parsed.host)
    }
}

fn extract_register_client_ip(
    conn_info: Option<&ConnectInfo<SocketAddr>>,
    headers: &HeaderMap,
) -> IpAddr {
    let trust_cf = std::env::var("CHALLENGER_MESH_TRUST_CF").as_deref() == Ok("1");
    let trust_xff = std::env::var("CHALLENGER_MESH_TRUST_XFF").as_deref() == Ok("1");
    extract_register_client_ip_with_flags(conn_info, headers, trust_cf, trust_xff)
}

fn extract_register_client_ip_with_flags(
    conn_info: Option<&ConnectInfo<SocketAddr>>,
    headers: &HeaderMap,
    trust_cf: bool,
    trust_xff: bool,
) -> IpAddr {
    let peer_ip = conn_info
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    if is_private_or_loopback_ip(peer_ip) {
        if trust_cf {
            let mut cf_vals = headers.get_all("cf-connecting-ip").iter();
            if let (Some(first), None) = (cf_vals.next(), cf_vals.next()) {
                if let Some(ip) = first
                    .to_str()
                    .ok()
                    .and_then(|s| s.trim().parse::<IpAddr>().ok())
                {
                    return normalize_rate_limit_ip(ip);
                }
            }
            // Never fall back to X-Forwarded-For when CHALLENGER_MESH_TRUST_CF=1.
            return normalize_rate_limit_ip(peer_ip);
        }
        if trust_xff {
            let xff_vals: Vec<&str> = headers
                .get_all("x-forwarded-for")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();
            for hdr in xff_vals.iter().rev() {
                for part in hdr.rsplit(',').map(str::trim) {
                    if let Ok(ip) = part.parse::<IpAddr>() {
                        if !is_private_or_loopback_ip(ip) {
                            return normalize_rate_limit_ip(ip);
                        }
                    }
                }
            }
        }
    }
    normalize_rate_limit_ip(peer_ip)
}

async fn register_handler(
    State(state): State<Arc<AppState>>,
    conn_info: Option<axum::Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let now = now_unix_secs();
    let client_ip = extract_register_client_ip(conn_info.as_ref().map(|e| &e.0), &headers);
    if !state.check_register_rate_limit(client_ip, now).await {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "registration rate limit exceeded; try again later",
        );
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("application/json")
    {
        return json_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/json",
        );
    }

    if body.len() > REGISTER_BODY_CAP_BYTES {
        return json_error(StatusCode::PAYLOAD_TOO_LARGE, "request body exceeds 8 KiB");
    }

    let req: RegisterRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return json_error(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")),
    };

    if let Err(e) = validate_identifier("id", &req.id, 64) {
        return json_error(StatusCode::BAD_REQUEST, e);
    }
    if let Err(e) = validate_identifier("region", &req.region, 64) {
        return json_error(StatusCode::BAD_REQUEST, e);
    }
    if req.kind != "relay" && req.kind != "wallet-ws" {
        return json_error(
            StatusCode::BAD_REQUEST,
            "kind must be 'relay' or 'wallet-ws'",
        );
    }
    if req.tier != "free" && req.tier != "x402" {
        return json_error(StatusCode::BAD_REQUEST, "tier must be 'free' or 'x402'");
    }
    if req.tier == "x402" && req.x402.is_none() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "x402 pricing metadata is required when tier is 'x402'",
        );
    }
    if req.capabilities.len() > MAX_CAPABILITIES {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("too many capabilities (max {MAX_CAPABILITIES})"),
        );
    }
    for cap in &req.capabilities {
        if let Err(e) = validate_identifier("capability", cap, MAX_CAPABILITY_LEN) {
            return json_error(StatusCode::BAD_REQUEST, e);
        }
    }

    // Strict SSRF check on node URL and optional facilitator URL.
    if let Err(e) = validate_https_public_url(&req.url) {
        return json_error(StatusCode::BAD_REQUEST, format!("invalid url: {e}"));
    }
    if let Some(ref pricing) = req.x402 {
        if pricing.pay_to.is_empty() || pricing.pay_to.len() > 128 {
            return json_error(StatusCode::BAD_REQUEST, "invalid x402.pay_to");
        }
        if pricing.asset.is_empty() || pricing.asset.len() > 32 {
            return json_error(StatusCode::BAD_REQUEST, "invalid x402.asset");
        }
        if let Err(e) = validate_https_public_url(&pricing.facilitator_url) {
            return json_error(
                StatusCode::BAD_REQUEST,
                format!("invalid x402.facilitator_url: {e}"),
            );
        }
    }

    // Timestamp freshness check (±300s).
    if now.abs_diff(req.timestamp) > MAX_TIMESTAMP_SKEW_SECS {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("timestamp skew exceeds ±{MAX_TIMESTAMP_SKEW_SECS}s"),
        );
    }

    // Ed25519 signature verification over canonical string.
    let canonical = canonical_registration_message(&req);
    if let Err(e) = verify_ed25519_signature(&req.pub_key_hex, &req.sig_hex, canonical.as_bytes())
    {
        return json_error(StatusCode::UNAUTHORIZED, e);
    }

    let normalized_pk = req.pub_key_hex.to_ascii_lowercase();
    let mut nodes = state.nodes.write().await;

    if let Some(existing) = nodes.get(&req.id) {
        match existing.pub_key_hex.as_deref() {
            Some(existing_pk) if existing_pk.eq_ignore_ascii_case(&normalized_pk) => {
                if req.timestamp <= existing.last_signed_timestamp {
                    return json_error(
                        StatusCode::CONFLICT,
                        "registration timestamp must be strictly monotonic",
                    );
                }
                let url_changed = req.url.trim_end_matches('/') != existing.url;
                let existing_is_seed = existing.is_seed;
                let existing_url = existing.url.clone();
                let existing_healthy = existing.healthy;
                let existing_peers = existing.peers;
                let existing_clients = existing.clients;
                let existing_latest_ledger_seq = existing.latest_ledger_seq;
                let existing_last_checked_at = existing.last_checked_at;
                let existing_last_healthy_at = existing.last_healthy_at;
                let existing_registered_at = existing.registered_at;
                let existing_unhealthy_since = existing.unhealthy_since;
                let existing_url_generation = existing.url_generation;
                let existing_last_probe_attempt_at = existing.last_probe_attempt_at;
                let existing_last_probe_cycle = existing.last_probe_cycle;

                if url_changed && !existing_is_seed {
                    if let Some(new_apex) = extract_apex_domain(&req.url) {
                        let apex_changed = extract_apex_domain(&existing_url).as_deref()
                            != Some(new_apex.as_str());
                        if apex_changed {
                            let per_apex_count = nodes
                                .values()
                                .filter(|n| {
                                    !n.is_seed
                                        && n.id != req.id
                                        && extract_apex_domain(&n.url).as_deref()
                                            == Some(new_apex.as_str())
                                })
                                .count();
                            if per_apex_count >= MAX_NODES_PER_APEX_DOMAIN {
                                return json_error(
                                    StatusCode::TOO_MANY_REQUESTS,
                                    format!(
                                        "domain '{new_apex}' reached maximum node limit ({MAX_NODES_PER_APEX_DOMAIN})"
                                    ),
                                );
                            }
                        }
                    }
                }

                let mut updated_node = MeshNode::from_parts(
                    req.id.clone(),
                    req.url,
                    req.kind,
                    req.region,
                    req.tier,
                    req.x402,
                    req.capabilities,
                    Some(normalized_pk),
                );
                updated_node.is_seed = existing_is_seed;
                updated_node.last_signed_timestamp = req.timestamp;
                if url_changed {
                    // MESH-CRIT-02: Always reset health telemetry when URL changes to
                    // prevent health-preservation URL swaps before probing the new target.
                    // Preserve probe scheduling timestamps (last_checked_at, last_probe_attempt_at,
                    // last_probe_cycle) so URL toggling cannot jump to the front of probe admission.
                    updated_node.url_generation = existing_url_generation.saturating_add(1);
                    updated_node.healthy = false;
                    updated_node.peers = 0;
                    updated_node.clients = 0;
                    updated_node.latest_ledger_seq = 0;
                    updated_node.last_checked_at = existing_last_checked_at;
                    updated_node.last_probe_attempt_at =
                        existing_last_probe_attempt_at.max(existing_last_checked_at);
                    updated_node.last_probe_cycle = existing_last_probe_cycle;
                    updated_node.last_healthy_at = 0;
                    if existing_healthy {
                        // A verified-healthy node migrating URLs gets a fresh probe grace window.
                        updated_node.registered_at = now;
                        updated_node.unhealthy_since = Some(now);
                    } else {
                        // Preserve earliest eviction timers so URL toggling cannot defeat eviction.
                        updated_node.registered_at = existing_registered_at;
                        updated_node.unhealthy_since = Some(
                            existing_unhealthy_since
                                .unwrap_or(existing_registered_at)
                                .min(now),
                        );
                    }
                } else {
                    // Preserve original registration time and last observed health telemetry
                    // across operator metadata refreshes so re-registering cannot reset eviction.
                    updated_node.url_generation = existing_url_generation;
                    updated_node.registered_at = existing_registered_at;
                    updated_node.healthy = existing_healthy;
                    updated_node.peers = existing_peers;
                    updated_node.clients = existing_clients;
                    updated_node.latest_ledger_seq = existing_latest_ledger_seq;
                    updated_node.last_checked_at = existing_last_checked_at;
                    updated_node.last_probe_attempt_at = existing_last_probe_attempt_at;
                    updated_node.last_probe_cycle = existing_last_probe_cycle;
                    updated_node.last_healthy_at = existing_last_healthy_at;
                    updated_node.unhealthy_since = existing_unhealthy_since;
                }
                if let Some(slot) = nodes.get_mut(&req.id) {
                    *slot = updated_node;
                }
                info!(id = %req.id, url_changed, "updated registered mesh node");
                return (
                    StatusCode::OK,
                    Json(RegisterResponse {
                        ok: true,
                        id: req.id,
                        updated: true,
                    }),
                )
                    .into_response();
            }
            _ => {
                warn!(id = %req.id, "rejected registration hijack attempt");
                return json_error(
                    StatusCode::FORBIDDEN,
                    "node id is already registered to a different operator key",
                );
            }
        }
    }

    // Evict stale, never-healthy, or persistently unhealthy community nodes before checking caps.
    nodes.retain(|_, n| {
        if n.is_seed {
            return true;
        }
        let never_healthy_too_long = !n.healthy
            && n.last_healthy_at == 0
            && now.saturating_sub(n.registered_at) > EVICT_NEVER_HEALTHY_AFTER_SECS;
        let unhealthy_too_long = !n.healthy
            && now.saturating_sub(n.unhealthy_since.unwrap_or(n.registered_at))
                > EVICT_UNHEALTHY_AFTER_SECS;
        let stale_unseen =
            now.saturating_sub(n.registered_at.max(n.last_healthy_at)) > EVICT_STALE_SEEN_SECS;
        !never_healthy_too_long && !unhealthy_too_long && !stale_unseen
    });

    // Enforce per-operator-key and per-apex-domain caps to prevent slot exhaustion.
    let per_key_count = nodes
        .values()
        .filter(|n| !n.is_seed && n.pub_key_hex.as_deref() == Some(normalized_pk.as_str()))
        .count();
    if per_key_count >= MAX_NODES_PER_OPERATOR_KEY {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            format!("operator key reached maximum node limit ({MAX_NODES_PER_OPERATOR_KEY})"),
        );
    }

    if let Some(new_apex) = extract_apex_domain(&req.url) {
        let per_apex_count = nodes
            .values()
            .filter(|n| !n.is_seed && extract_apex_domain(&n.url).as_deref() == Some(new_apex.as_str()))
            .count();
        if per_apex_count >= MAX_NODES_PER_APEX_DOMAIN {
            return json_error(
                StatusCode::TOO_MANY_REQUESTS,
                format!("domain '{new_apex}' reached maximum node limit ({MAX_NODES_PER_APEX_DOMAIN})"),
            );
        }
    }

    if nodes.len() >= MAX_REGISTERED_NODES {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            format!("mesh directory capacity reached ({MAX_REGISTERED_NODES} nodes)"),
        );
    }

    let mut new_node = MeshNode::from_parts(
        req.id.clone(),
        req.url,
        req.kind,
        req.region,
        req.tier,
        req.x402,
        req.capabilities,
        Some(normalized_pk),
    );
    new_node.registered_at = now;
    new_node.unhealthy_since = Some(now);
    new_node.last_signed_timestamp = req.timestamp;
    nodes.insert(req.id.clone(), new_node);
    info!(id = %req.id, total = nodes.len(), "registered new mesh node");

    (
        StatusCode::OK,
        Json(RegisterResponse {
            ok: true,
            id: req.id,
            updated: false,
        }),
    )
        .into_response()
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    total_nodes: usize,
    healthy_nodes: usize,
}

async fn health_handler(State(state): State<Arc<AppState>>) -> Response {
    let (total_nodes, healthy_nodes) = {
        let guard = state.nodes.read().await;
        let total = guard.len();
        let healthy = guard.values().filter(|n| n.healthy).count();
        (total, healthy)
    };

    (
        StatusCode::OK,
        Json(HealthResponse {
            status: "ok",
            service: "challenger-mesh",
            total_nodes,
            healthy_nodes,
        }),
    )
        .into_response()
}

async fn metrics_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    const PROXY_HEADERS: [&str; 5] = [
        "cf-connecting-ip",
        "x-forwarded-for",
        "x-challenger-client-ip",
        "true-client-ip",
        "forwarded",
    ];
    if !is_private_or_loopback_ip(addr.ip())
        || PROXY_HEADERS.iter().any(|h| headers.contains_key(*h))
    {
        return json_error(
            StatusCode::FORBIDDEN,
            "metrics endpoint is restricted to direct loopback and private network requests",
        );
    }

    let (total, healthy, x402) = {
        let guard = state.nodes.read().await;
        let total = guard.len();
        let healthy = guard.values().filter(|n| n.healthy).count();
        let x402 = guard.values().filter(|n| n.tier == "x402").count();
        (total, healthy, x402)
    };
    let cycles = state.probe_cycles_total.load(Ordering::Relaxed);

    let body = format!(
        "# HELP challenger_mesh_nodes_total Total nodes tracked in the mesh directory.\n\
         # TYPE challenger_mesh_nodes_total gauge\n\
         challenger_mesh_nodes_total {total}\n\
         # HELP challenger_mesh_nodes_healthy Currently healthy nodes in the mesh directory.\n\
         # TYPE challenger_mesh_nodes_healthy gauge\n\
         challenger_mesh_nodes_healthy {healthy}\n\
         # HELP challenger_mesh_nodes_x402 Total x402-tier nodes in the mesh directory.\n\
         # TYPE challenger_mesh_nodes_x402 gauge\n\
         challenger_mesh_nodes_x402 {x402}\n\
         # HELP challenger_mesh_probe_cycles_total Total completed background health probe cycles.\n\
         # TYPE challenger_mesh_probe_cycles_total counter\n\
         challenger_mesh_probe_cycles_total {cycles}\n"
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    (StatusCode::OK, headers, body).into_response()
}

#[derive(Debug, Deserialize)]
struct RemoteHealthPayload {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    peers: Option<u64>,
    #[serde(default)]
    clients: Option<u64>,
    #[serde(default)]
    latest_ledger_seq: Option<u32>,
}

#[derive(Debug)]
struct ProbeOutcome {
    healthy: bool,
    peers: u64,
    clients: u64,
    latest_ledger_seq: u32,
}

fn parse_health_probe_body(body: &str) -> Result<ProbeOutcome, String> {
    let payload = serde_json::from_str::<RemoteHealthPayload>(body.trim())
        .map_err(|e| format!("invalid JSON health response: {e}"))?;
    let ok = payload
        .status
        .as_deref()
        .map(|s| s.eq_ignore_ascii_case("ok"))
        .unwrap_or(false);
    if !ok {
        return Err("health response missing status \"ok\"".to_string());
    }
    Ok(ProbeOutcome {
        healthy: true,
        peers: payload.peers.unwrap_or(0),
        clients: payload.clients.unwrap_or(0),
        latest_ledger_seq: payload.latest_ledger_seq.unwrap_or(0),
    })
}

async fn resolve_probe_target(
    health_url: &str,
    allow_core_domains: bool,
) -> Result<(ParsedHttpsUrl, SocketAddr), String> {
    let parsed = parse_and_validate_https_url_inner(health_url, allow_core_domains)?;
    let addrs = tokio::time::timeout(
        DNS_LOOKUP_TIMEOUT,
        tokio::net::lookup_host((parsed.host.as_str(), parsed.port)),
    )
    .await
    .map_err(|_| "dns resolution timed out".to_string())?
    .map_err(|e| format!("dns resolution failed: {e}"))?;

    let target_addr = addrs
        .into_iter()
        .find(|sa| !is_disallowed_ssrf_ip(sa.ip()))
        .ok_or_else(|| "no permitted public IP addresses resolved".to_string())?;
    Ok((parsed, target_addr))
}

struct TokioIoAdapter(tokio::net::TcpStream);

impl Read for TokioIoAdapter {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.try_read(buf)
    }
}

impl Write for TokioIoAdapter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.try_write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

async fn probe_https_health_resolved_async(
    connector: &SslConnector,
    parsed: &ParsedHttpsUrl,
    target_addr: SocketAddr,
) -> Result<ProbeOutcome, String> {
    let tcp = tokio::net::TcpStream::connect(target_addr)
        .await
        .map_err(|e| format!("tcp connect failed: {e}"))?;

    let mut handshake = connector.connect(&parsed.host, TokioIoAdapter(tcp));
    let mut tls = loop {
        match handshake {
            Ok(stream) => break stream,
            Err(HandshakeError::WouldBlock(mid)) => {
                match mid.error().code() {
                    ErrorCode::WANT_READ => {
                        mid.get_ref()
                            .0
                            .readable()
                            .await
                            .map_err(|e| format!("tcp readable failed during tls handshake: {e}"))?;
                    }
                    ErrorCode::WANT_WRITE => {
                        mid.get_ref()
                            .0
                            .writable()
                            .await
                            .map_err(|e| format!("tcp writable failed during tls handshake: {e}"))?;
                    }
                    _ => return Err(format!("tls handshake failed: {}", mid.error())),
                }
                handshake = mid.handshake();
            }
            Err(HandshakeError::Failure(mid)) => {
                return Err(format!("tls handshake failed: {}", mid.error()));
            }
            Err(HandshakeError::SetupFailure(e)) => {
                return Err(format!("tls handshake setup failed: {e}"));
            }
        }
    };

    let host_header = if parsed.port == 443 {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: challenger-mesh/0.1\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        parsed.path_and_query, host_header
    );
    let req_bytes = req.as_bytes();
    let mut written = 0;
    while written < req_bytes.len() {
        match tls.ssl_write(&req_bytes[written..]) {
            Ok(0) => return Err("http write closed early".to_string()),
            Ok(n) => written += n,
            Err(e) => match e.code() {
                ErrorCode::WANT_READ => {
                    tls.get_ref()
                        .0
                        .readable()
                        .await
                        .map_err(|e| format!("tcp readable failed during http write: {e}"))?;
                }
                ErrorCode::WANT_WRITE => {
                    tls.get_ref()
                        .0
                        .writable()
                        .await
                        .map_err(|e| format!("tcp writable failed during http write: {e}"))?;
                }
                _ => return Err(format!("http write failed: {e}")),
            },
        }
    }

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    loop {
        match tls.ssl_read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > PROBE_MAX_RESPONSE_BYTES {
                    return Err("http probe response exceeded size limit".to_string());
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) => match e.code() {
                ErrorCode::WANT_READ => {
                    tls.get_ref()
                        .0
                        .readable()
                        .await
                        .map_err(|e| format!("tcp readable failed during http read: {e}"))?;
                }
                ErrorCode::WANT_WRITE => {
                    tls.get_ref()
                        .0
                        .writable()
                        .await
                        .map_err(|e| format!("tcp writable failed during http read: {e}"))?;
                }
                ErrorCode::ZERO_RETURN => break,
                ErrorCode::SYSCALL if e.io_error().is_none() => break,
                _ => return Err(format!("http read failed: {e}")),
            },
        }
    }

    let raw = String::from_utf8_lossy(&buf);
    let (head, body_raw) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let status_line = head.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code != 200 {
        return Err(format!("unexpected HTTP status {status_code}"));
    }

    let is_chunked = head.lines().any(|line| {
        line.to_ascii_lowercase()
            .starts_with("transfer-encoding:")
            && line.to_ascii_lowercase().contains("chunked")
    });
    let body = if is_chunked {
        decode_chunked_body(body_raw)
    } else {
        body_raw.to_string()
    };

    parse_health_probe_body(&body)
}

fn decode_chunked_body(input: &str) -> String {
    let mut out = Vec::new();
    let mut rest = input.as_bytes();
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let size_line = &rest[..pos];
        let after_size = &rest[pos + 2..];
        let size_str = std::str::from_utf8(size_line).unwrap_or("");
        let hex_part = size_str.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        if len == 0 || len > after_size.len() {
            break;
        }
        out.extend_from_slice(&after_size[..len]);
        rest = after_size[len..].strip_prefix(b"\r\n").unwrap_or(b"");
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn run_probe_cycle_with<R, RFut, P, PFut>(
    state: &Arc<AppState>,
    seed_sem: Arc<Semaphore>,
    community_sem: Arc<Semaphore>,
    probe_timeout: Duration,
    cycle_timeout: Duration,
    resolver: R,
    prober: P,
) where
    R: Fn(String, bool) -> RFut + Send + Sync + 'static,
    RFut: std::future::Future<Output = Result<(ParsedHttpsUrl, SocketAddr), String>> + Send + 'static,
    P: Fn(ParsedHttpsUrl, SocketAddr) -> PFut + Send + Sync + 'static,
    PFut: std::future::Future<Output = Result<ProbeOutcome, String>> + Send + 'static,
{
    struct ProbeTarget {
        priority: (u64, u64, u64),
        id: String,
        url: String,
        health_url: String,
        is_seed: bool,
        url_generation: u64,
    }

    let cycle_seq = state.probe_cycles_total.load(Ordering::Relaxed);
    let mut seed_targets = Vec::new();
    let mut community_targets = Vec::new();
    {
        let guard = state.nodes.read().await;
        for n in guard.values() {
            let attempt_ts = n.last_probe_attempt_at.max(n.last_checked_at);
            let tie_key = state.probe_tie_key(cycle_seq, &n.id);
            let item = ProbeTarget {
                priority: (attempt_ts, n.last_probe_cycle, tie_key),
                id: n.id.clone(),
                url: n.url.clone(),
                health_url: n.health_url.clone(),
                is_seed: n.is_seed,
                url_generation: n.url_generation,
            };
            if n.is_seed {
                seed_targets.push(item);
            } else {
                community_targets.push(item);
            }
        }
    }
    // Probe least-recently-attempted (and newly registered, attempt_ts == 0) nodes
    // first, breaking ties with a per-cycle keyed hash so slow-loris community nodes
    // with lexically minimal IDs or URL toggles cannot monopolize FIFO semaphore permits.
    seed_targets.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    community_targets.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));

    let cycle_deadline = tokio::time::Instant::now() + cycle_timeout;
    let resolver = Arc::new(resolver);
    let prober = Arc::new(prober);

    let dispatch_pool = |pool_targets: Vec<ProbeTarget>,
                         sem: Arc<Semaphore>,
                         resolver: Arc<R>,
                         prober: Arc<P>| async move {
        let mut handles = Vec::with_capacity(pool_targets.len());
        for ProbeTarget {
            priority: _,
            id,
            url: probed_url,
            health_url,
            is_seed,
            url_generation: probed_gen,
        } in pool_targets
        {
            // Explicitly check deadline BEFORE and AFTER acquiring the permit because
            // tokio::time::timeout_at polls the inner future first even if already expired.
            if tokio::time::Instant::now() >= cycle_deadline {
                break;
            }
            let permit = match tokio::time::timeout_at(cycle_deadline, sem.clone().acquire_owned()).await {
                Ok(Ok(p)) => p,
                Ok(Err(_)) | Err(_) => break,
            };
            if tokio::time::Instant::now() >= cycle_deadline {
                drop(permit);
                break;
            }
            let resolver = Arc::clone(&resolver);
            let prober = Arc::clone(&prober);
            // Permit acquired in strict sorted order before spawn; once admitted, let the
            // active probe finish under its own DNS/probe timeouts so slow/dead endpoints
            // are always recorded as Completed(Err(_)).
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                let outcome = match resolver(health_url, is_seed).await {
                    Ok((parsed, target_addr)) => {
                        match tokio::time::timeout(probe_timeout, prober(parsed, target_addr)).await {
                            Ok(res) => res,
                            Err(_) => Err("http probe wall-clock deadline exceeded".to_string()),
                        }
                    }
                    Err(e) => Err(e),
                };
                (id, probed_url, probed_gen, outcome)
            }));
        }
        handles
    };

    let (seed_handles, community_handles) = tokio::join!(
        dispatch_pool(seed_targets, seed_sem, Arc::clone(&resolver), Arc::clone(&prober)),
        dispatch_pool(community_targets, community_sem, resolver, prober),
    );
    let mut handles = seed_handles;
    handles.extend(community_handles);

    let checked_at = now_unix_secs();
    let mut results = Vec::with_capacity(handles.len());
    for handle in handles {
        if let Ok(item) = handle.await {
            results.push(item);
        }
    }

    {
        let mut guard = state.nodes.write().await;
        for (id, probed_url, probed_gen, outcome) in results {
            if let Some(node) = guard.get_mut(&id) {
                // Always advance probe scheduling state even when discarding a stale result
                // after an in-flight URL change, so URL toggling cannot keep a node at priority 0.
                node.last_probe_attempt_at = node.last_probe_attempt_at.max(checked_at);
                node.last_probe_cycle = node.last_probe_cycle.max(cycle_seq.saturating_add(1));
                if node.url_generation != probed_gen || node.url != probed_url {
                    debug!(
                        id = %id,
                        probed_gen,
                        current_gen = node.url_generation,
                        "discarding stale probe result after URL change"
                    );
                    continue;
                }
                node.last_checked_at = checked_at;
                match outcome {
                    Ok(o) => {
                        node.healthy = o.healthy;
                        node.peers = o.peers;
                        node.clients = o.clients;
                        node.latest_ledger_seq = o.latest_ledger_seq;
                        if o.healthy {
                            node.last_healthy_at = checked_at;
                            node.unhealthy_since = None;
                        } else if node.unhealthy_since.is_none() {
                            node.unhealthy_since = Some(checked_at);
                        }
                        debug!(
                            id = %id,
                            healthy = o.healthy,
                            peers = o.peers,
                            clients = o.clients,
                            ledger = o.latest_ledger_seq,
                            "probe succeeded"
                        );
                    }
                    Err(e) => {
                        node.healthy = false;
                        if node.unhealthy_since.is_none() {
                            node.unhealthy_since = Some(checked_at);
                        }
                        debug!(id = %id, error = %e, "probe failed");
                    }
                }
            }
        }
    }

    state.probe_cycles_total.fetch_add(1, Ordering::Relaxed);
}

async fn run_probe_cycle(state: &Arc<AppState>) {
    let connector = match SslConnector::builder(SslMethod::tls()) {
        Ok(b) => Arc::new(b.build()),
        Err(e) => {
            warn!(error = %e, "failed to initialize TLS connector for probe cycle");
            return;
        }
    };
    let seed_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SEED_PROBES));
    let community_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));
    run_probe_cycle_with(
        state,
        seed_sem,
        community_sem,
        PROBE_TIMEOUT,
        PROBE_CYCLE_TIMEOUT,
        |health_url, is_seed| async move { resolve_probe_target(&health_url, is_seed).await },
        move |parsed, target_addr| {
            let connector = Arc::clone(&connector);
            async move { probe_https_health_resolved_async(&connector, &parsed, target_addr).await }
        },
    )
    .await;
}

async fn prober_loop(
    state: Arc<AppState>,
    interval_secs: u64,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                run_probe_cycle(&state).await;
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    info!("background health prober shutting down");
                    break;
                }
            }
        }
    }
}

fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/network.json", get(network_json_handler))
        .route(
            "/register",
            post(register_handler).layer(DefaultBodyLimit::max(REGISTER_BODY_CAP_BYTES)),
        )
        .route("/health", get(health_handler))
        .route("/metrics", get(metrics_handler))
        .with_state(state)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => info!("received SIGINT, initiating graceful shutdown"),
        _ = terminate => info!("received SIGTERM, initiating graceful shutdown"),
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

    let config = match Config::from_args(std::env::args()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };

    let seeds = match load_seed_nodes(config.seed_file.as_ref()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };

    let state = Arc::new(AppState::new(config.network, seeds));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let prober_handle = tokio::spawn(prober_loop(
        Arc::clone(&state),
        config.probe_interval_secs,
        shutdown_rx,
    ));

    let app = build_router(Arc::clone(&state));
    let listener = match tokio::net::TcpListener::bind(config.listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: failed to bind {}: {e}", config.listen);
            std::process::exit(1);
        }
    };

    info!(
        listen = %config.listen,
        network = config.network.as_str(),
        probe_interval_secs = config.probe_interval_secs,
        "challenger-mesh listening"
    );

    if let Err(e) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    {
        warn!(error = %e, "server exited with error");
    }

    let _ = shutdown_tx.send(true);
    let _ = prober_handle.await;
    info!("challenger-mesh stopped cleanly");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use openssl::pkey::Private;
    use openssl::sign::Signer;
    use serde_json::{json, Value};
    use tower::ServiceExt;

    fn generate_ed25519_keypair() -> (PKey<Private>, String) {
        let key = PKey::generate_ed25519().expect("generate ed25519 key");
        let raw_pub = key.raw_public_key().expect("raw public key");
        (key, hex::encode(raw_pub))
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_registration_full(
        key: &PKey<Private>,
        id: &str,
        url: &str,
        region: &str,
        kind: &str,
        tier: &str,
        capabilities: &[&str],
        x402: Option<&X402Pricing>,
        timestamp: u64,
    ) -> String {
        let req = RegisterRequest {
            id: id.to_string(),
            url: url.to_string(),
            region: region.to_string(),
            kind: kind.to_string(),
            tier: tier.to_string(),
            x402: x402.cloned(),
            capabilities: capabilities.iter().map(|s| (*s).to_string()).collect(),
            pub_key_hex: String::new(),
            timestamp,
            sig_hex: String::new(),
        };
        let canonical = canonical_registration_message(&req);
        let mut signer = Signer::new_without_digest(key).expect("ed25519 signer");
        let sig = signer
            .sign_oneshot_to_vec(canonical.as_bytes())
            .expect("sign");
        hex::encode(sig)
    }

    fn sign_registration(
        key: &PKey<Private>,
        id: &str,
        url: &str,
        region: &str,
        tier: &str,
        timestamp: u64,
    ) -> String {
        sign_registration_full(key, id, url, region, "relay", tier, &[], None, timestamp)
    }

    fn test_state() -> Arc<AppState> {
        Arc::new(AppState::new(Network::Mainnet, default_seed_nodes()))
    }

    async fn send_register(app: &Router, payload: &Value) -> (StatusCode, Value) {
        let req = Request::builder()
            .method("POST")
            .uri("/register")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json)
    }

    #[tokio::test]
    async fn signed_ed25519_registration_succeeds_and_appears_in_network_json() {
        let state = test_state();
        let app = build_router(state);
        let (key, pk_hex) = generate_ed25519_keypair();
        let ts = now_unix_secs();
        let id = "us-east-operator-1";
        let url = "https://relay-us.example.com";
        let region = "us-east";
        let tier = "free";
        let sig_hex = sign_registration_full(
            &key,
            id,
            url,
            region,
            "relay",
            tier,
            &["validations", "proofs"],
            None,
            ts,
        );

        let payload = json!({
            "id": id,
            "url": url,
            "region": region,
            "kind": "relay",
            "tier": tier,
            "capabilities": ["validations", "proofs"],
            "pub_key_hex": pk_hex,
            "timestamp": ts,
            "sig_hex": sig_hex
        });

        let (status, body) = send_register(&app, &payload).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert_eq!(body["ok"], true);
        assert_eq!(body["id"], id);
        assert_eq!(body["updated"], false);

        let req = Request::builder()
            .method("GET")
            .uri("/network.json")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
            "*"
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=15, s-maxage=30"
        );
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );

        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let net: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(net["ok"], true);
        assert_eq!(net["schema"], "challenger-network-v1");
        assert_eq!(net["local_ws_default"], "ws://127.0.0.1:6006");
        let nodes = net["nodes"].as_array().unwrap();
        assert!(nodes.iter().any(|n| n["id"] == id && n["ws_url"] == "wss://relay-us.example.com/ws"));
    }

    #[tokio::test]
    async fn hijacking_existing_id_with_different_key_is_rejected_403() {
        let state = test_state();
        let app = build_router(state);
        let (key1, pk1) = generate_ed25519_keypair();
        let (key2, pk2) = generate_ed25519_keypair();
        let ts = now_unix_secs();
        let id = "eu-operator-pinned";
        let url = "https://pinned.example.com";

        let sig1 = sign_registration(&key1, id, url, "eu-west", "free", ts);
        let payload1 = json!({
            "id": id,
            "url": url,
            "region": "eu-west",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk1,
            "timestamp": ts,
            "sig_hex": sig1
        });
        let (status1, _) = send_register(&app, &payload1).await;
        assert_eq!(status1, StatusCode::OK);

        // Attacker attempts to overwrite the same id with a different Ed25519 key.
        let sig2 = sign_registration(&key2, id, "https://evil.example.com", "eu-west", "free", ts);
        let payload2 = json!({
            "id": id,
            "url": "https://evil.example.com",
            "region": "eu-west",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk2,
            "timestamp": ts,
            "sig_hex": sig2
        });
        let (status2, body2) = send_register(&app, &payload2).await;
        assert_eq!(status2, StatusCode::FORBIDDEN, "body: {body2}");
        assert_eq!(body2["ok"], false);

        // Original operator CAN update in-place with the matching key and strictly greater timestamp.
        let ts_update = ts + 1;
        let sig1_update = sign_registration(
            &key1,
            id,
            "https://pinned-v2.example.com",
            "eu-west",
            "free",
            ts_update,
        );
        let payload1_update = json!({
            "id": id,
            "url": "https://pinned-v2.example.com",
            "region": "eu-west",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk1,
            "timestamp": ts_update,
            "sig_hex": sig1_update
        });
        let (status3, body3) = send_register(&app, &payload1_update).await;
        assert_eq!(status3, StatusCode::OK, "body: {body3}");
        assert_eq!(body3["updated"], true);
    }

    #[tokio::test]
    async fn expired_timestamp_is_rejected_400() {
        let state = test_state();
        let app = build_router(state);
        let (key, pk_hex) = generate_ed25519_keypair();
        let stale_ts = now_unix_secs().saturating_sub(600);
        let id = "stale-node";
        let url = "https://stale.example.com";
        let sig_hex = sign_registration(&key, id, url, "ap-south", "free", stale_ts);

        let payload = json!({
            "id": id,
            "url": url,
            "region": "ap-south",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk_hex,
            "timestamp": stale_ts,
            "sig_hex": sig_hex
        });

        let (status, body) = send_register(&app, &payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
        assert_eq!(body["ok"], false);
    }

    #[tokio::test]
    async fn ssrf_urls_are_rejected_400() {
        let state = test_state();
        let app = build_router(state);
        let (key, pk_hex) = generate_ed25519_keypair();
        let ts = now_unix_secs();

        let bad_urls = [
            "http://relay.example.com",
            "https://127.0.0.1",
            "https://10.0.0.1",
            "https://localhost",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.0.1",
            "https://[::1]",
            "https://node.local",
            "https://metadata.google.internal",
        ];

        for (i, bad_url) in bad_urls.iter().enumerate() {
            let id = format!("ssrf-test-{i}");
            let sig_hex = sign_registration(&key, &id, bad_url, "us-west", "free", ts);
            let payload = json!({
                "id": id,
                "url": bad_url,
                "region": "us-west",
                "kind": "relay",
                "tier": "free",
                "pub_key_hex": pk_hex,
                "timestamp": ts,
                "sig_hex": sig_hex
            });
            let (status, body) = send_register(&app, &payload).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "expected 400 for {bad_url}, got {status}: {body}"
            );
        }
    }

    #[tokio::test]
    async fn network_json_sorts_healthy_first_and_filters_by_tier_x402() {
        let mut unhealthy_free = MeshNode::from_parts(
            "aaa-unhealthy-free".to_string(),
            "https://free-down.example.com".to_string(),
            "relay".to_string(),
            "eu-central".to_string(),
            "free".to_string(),
            None,
            vec!["validations".to_string()],
            None,
        );
        unhealthy_free.healthy = false;

        let mut healthy_free = MeshNode::from_parts(
            "zzz-healthy-free".to_string(),
            "https://free-up.example.com".to_string(),
            "relay".to_string(),
            "eu-central".to_string(),
            "free".to_string(),
            None,
            vec!["validations".to_string()],
            None,
        );
        healthy_free.healthy = true;
        healthy_free.latest_ledger_seq = 95_000_000;

        let mut unhealthy_x402 = MeshNode::from_parts(
            "bbb-unhealthy-x402".to_string(),
            "https://paid-down.example.com".to_string(),
            "relay".to_string(),
            "us-east".to_string(),
            "x402".to_string(),
            Some(X402Pricing {
                pay_to: "rPayToAddress111111111111111111111".to_string(),
                price_drops: 1000,
                asset: "XRP".to_string(),
                facilitator_url: "https://x402.example.com".to_string(),
            }),
            vec!["proofs".to_string()],
            None,
        );
        unhealthy_x402.healthy = false;

        let mut healthy_x402 = MeshNode::from_parts(
            "ccc-healthy-x402".to_string(),
            "https://paid-up.example.com".to_string(),
            "relay".to_string(),
            "us-east".to_string(),
            "x402".to_string(),
            Some(X402Pricing {
                pay_to: "rPayToAddress222222222222222222222".to_string(),
                price_drops: 500,
                asset: "XRP".to_string(),
                facilitator_url: "https://x402.example.com".to_string(),
            }),
            vec!["proofs".to_string()],
            None,
        );
        healthy_x402.healthy = true;
        healthy_x402.latest_ledger_seq = 95_000_010;

        let state = Arc::new(AppState::new(
            Network::Mainnet,
            vec![unhealthy_free, healthy_free, unhealthy_x402, healthy_x402],
        ));
        let app = build_router(state);

        // Unfiltered: healthy nodes come first (highest ledger seq first), then unhealthy.
        let req_all = Request::builder()
            .method("GET")
            .uri("/network.json")
            .body(Body::empty())
            .unwrap();
        let resp_all = app.clone().oneshot(req_all).await.unwrap();
        let all_json: Value = serde_json::from_slice(
            &to_bytes(resp_all.into_body(), 1024 * 1024).await.unwrap(),
        )
        .unwrap();
        let all_ids: Vec<&str> = all_json["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            all_ids,
            vec![
                "ccc-healthy-x402",
                "zzz-healthy-free",
                "aaa-unhealthy-free",
                "bbb-unhealthy-x402"
            ]
        );

        // Filtered by ?tier=x402: only x402 nodes, still sorted healthy-first.
        let req_x402 = Request::builder()
            .method("GET")
            .uri("/network.json?tier=x402")
            .body(Body::empty())
            .unwrap();
        let resp_x402 = app.clone().oneshot(req_x402).await.unwrap();
        let x402_json: Value = serde_json::from_slice(
            &to_bytes(resp_x402.into_body(), 1024 * 1024).await.unwrap(),
        )
        .unwrap();
        let x402_ids: Vec<&str> = x402_json["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["id"].as_str().unwrap())
            .collect();
        assert_eq!(x402_ids, vec!["ccc-healthy-x402", "bbb-unhealthy-x402"]);
    }

    #[tokio::test]
    async fn metrics_restricts_public_ips_and_allows_loopback() {
        let state = test_state();
        let app = build_router(state);

        // Public IP -> 403
        let mut req_pub = Request::builder()
            .method("GET")
            .uri("/metrics")
            .body(Body::empty())
            .unwrap();
        req_pub
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 42], 54321))));
        let resp_pub = app.clone().oneshot(req_pub).await.unwrap();
        assert_eq!(resp_pub.status(), StatusCode::FORBIDDEN);

        // Loopback IP -> 200 with Prometheus gauges
        let mut req_local = Request::builder()
            .method("GET")
            .uri("/metrics")
            .body(Body::empty())
            .unwrap();
        req_local
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 54321))));
        let resp_local = app.clone().oneshot(req_local).await.unwrap();
        assert_eq!(resp_local.status(), StatusCode::OK);
        let text = String::from_utf8(
            to_bytes(resp_local.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(text.contains("challenger_mesh_nodes_total 1"));
        assert!(text.contains("challenger_mesh_nodes_healthy 0"));
        assert!(text.contains("challenger_mesh_nodes_x402 0"));
        assert!(text.contains("challenger_mesh_probe_cycles_total 0"));

        // Loopback IP with any proxy header -> 403
        for proxy_hdr in [
            "cf-connecting-ip",
            "x-forwarded-for",
            "x-challenger-client-ip",
            "true-client-ip",
            "forwarded",
        ] {
            let mut req_proxied = Request::builder()
                .method("GET")
                .uri("/metrics")
                .header(proxy_hdr, "198.51.100.9")
                .body(Body::empty())
                .unwrap();
            req_proxied
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 54321))));
            let resp_proxied = app.clone().oneshot(req_proxied).await.unwrap();
            assert_eq!(
                resp_proxied.status(),
                StatusCode::FORBIDDEN,
                "expected 403 when {proxy_hdr} is present"
            );
        }
    }

    #[tokio::test]
    async fn url_change_on_register_resets_health_telemetry() {
        let state = test_state();
        let app = build_router(Arc::clone(&state));
        let (key, pk_hex) = generate_ed25519_keypair();
        let ts = now_unix_secs();
        let id = "swap-test-node";
        let url1 = "https://good.example.com";

        let sig1 = sign_registration(&key, id, url1, "eu-central", "free", ts);
        let payload1 = json!({
            "id": id,
            "url": url1,
            "region": "eu-central",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk_hex,
            "timestamp": ts,
            "sig_hex": sig1
        });
        let (s1, _) = send_register(&app, &payload1).await;
        assert_eq!(s1, StatusCode::OK);

        // Simulate successful health probe.
        {
            let mut guard = state.nodes.write().await;
            let n = guard.get_mut(id).unwrap();
            n.healthy = true;
            n.peers = 12;
            n.latest_ledger_seq = 95_000_000;
        }

        // Same-URL metadata update preserves health telemetry.
        let ts_same = ts + 1;
        let sig_same = sign_registration(&key, id, url1, "eu-west", "free", ts_same);
        let payload_same = json!({
            "id": id,
            "url": url1,
            "region": "eu-west",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk_hex,
            "timestamp": ts_same,
            "sig_hex": sig_same
        });
        let (s_same, _) = send_register(&app, &payload_same).await;
        assert_eq!(s_same, StatusCode::OK);
        {
            let guard = state.nodes.read().await;
            let n = guard.get(id).unwrap();
            assert!(n.healthy);
            assert_eq!(n.peers, 12);
            assert_eq!(n.latest_ledger_seq, 95_000_000);
        }

        // Changing URL MUST reset healthy, peers, and latest_ledger_seq.
        let ts2 = ts + 2;
        let url2 = "https://swapped.example.com";
        let sig2 = sign_registration(&key, id, url2, "eu-west", "free", ts2);
        let payload2 = json!({
            "id": id,
            "url": url2,
            "region": "eu-west",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk_hex,
            "timestamp": ts2,
            "sig_hex": sig2
        });
        let (s2, _) = send_register(&app, &payload2).await;
        assert_eq!(s2, StatusCode::OK);
        {
            let guard = state.nodes.read().await;
            let n = guard.get(id).unwrap();
            assert!(!n.healthy);
            assert_eq!(n.peers, 0);
            assert_eq!(n.latest_ledger_seq, 0);
        }
    }

    #[tokio::test]
    async fn port_core_domain_and_nat64_urls_are_rejected() {
        let bad = [
            "https://relay.example.com:8443",
            "https://relay.example.com:80",
            "https://challenger.sh",
            "https://light.challenger.sh",
            "https://lukejudges.com",
            "https://mesh.lukejudges.com",
            "https://[64:ff9b::127.0.0.1]",
            "https://[64:ff9b::a00:1]",
        ];
        for url in bad {
            assert!(
                parse_and_validate_https_url(url).is_err(),
                "expected error for {url}"
            );
        }
        assert!(parse_and_validate_https_url("https://relay.example.com").is_ok());
        assert!(parse_and_validate_https_url("https://relay.example.com:443").is_ok());
    }

    #[test]
    fn health_probe_requires_valid_json_with_status_ok() {
        assert!(parse_health_probe_body("<html>200 OK</html>").is_err());
        assert!(parse_health_probe_body("{}").is_err());
        assert!(parse_health_probe_body(r#"{"status":"degraded"}"#).is_err());
        let ok = parse_health_probe_body(
            r#"{"status":"ok","peers":8,"clients":3,"latest_ledger_seq":95000001}"#,
        )
        .expect("valid ok health json");
        assert!(ok.healthy);
        assert_eq!(ok.peers, 8);
        assert_eq!(ok.clients, 3);
        assert_eq!(ok.latest_ledger_seq, 95_000_001);
    }

    #[tokio::test]
    async fn stale_unhealthy_nodes_are_evicted_at_capacity() {
        let state = test_state();
        let now = now_unix_secs();
        {
            let mut guard = state.nodes.write().await;
            for i in 0..(MAX_REGISTERED_NODES - 1) {
                let mut n = MeshNode::from_parts(
                    format!("comm-{i}"),
                    format!("https://comm-{i}.example.com"),
                    "relay".to_string(),
                    "eu-central".to_string(),
                    "free".to_string(),
                    None,
                    vec![],
                    Some("00".repeat(32)),
                );
                n.healthy = false;
                n.registered_at = now.saturating_sub(EVICT_UNHEALTHY_AFTER_SECS + 60);
                n.unhealthy_since = Some(now.saturating_sub(EVICT_UNHEALTHY_AFTER_SECS + 60));
                guard.insert(n.id.clone(), n);
            }
            assert_eq!(guard.len(), MAX_REGISTERED_NODES);
        }

        let app = build_router(Arc::clone(&state));
        let (key, pk_hex) = generate_ed25519_keypair();
        let id = "fresh-community-node";
        let url = "https://fresh.example.com";
        let sig = sign_registration(&key, id, url, "us-east", "free", now);
        let payload = json!({
            "id": id,
            "url": url,
            "region": "us-east",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk_hex,
            "timestamp": now,
            "sig_hex": sig
        });
        let (status, body) = send_register(&app, &payload).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert!(state.nodes.read().await.contains_key(id));
    }

    #[tokio::test]
    async fn register_rate_limits_per_ip() {
        let state = test_state();
        let app = build_router(state);
        let (key, pk_hex) = generate_ed25519_keypair();
        let ts = now_unix_secs();
        let id = "rate-limit-node";
        let url = "https://rl.example.com";
        let sig = sign_registration(&key, id, url, "eu-central", "free", ts);
        let payload = json!({
            "id": id,
            "url": url,
            "region": "eu-central",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk_hex,
            "timestamp": ts,
            "sig_hex": sig
        });

        for i in 0..REGISTER_RATE_LIMIT_MAX_REQS {
            let cur_ts = ts + u64::from(i);
            let cur_sig = sign_registration(&key, id, url, "eu-central", "free", cur_ts);
            let cur_payload = json!({
                "id": id,
                "url": url,
                "region": "eu-central",
                "kind": "relay",
                "tier": "free",
                "pub_key_hex": pk_hex,
                "timestamp": cur_ts,
                "sig_hex": cur_sig
            });
            let (status, _) = send_register(&app, &cur_payload).await;
            assert_eq!(status, StatusCode::OK);
        }
        let (status, _) = send_register(&app, &payload).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn signature_binds_x402_kind_capabilities_and_rejects_replay() {
        let state = test_state();
        let app = build_router(state);
        let (key, pk_hex) = generate_ed25519_keypair();
        let ts = now_unix_secs();
        let id = "x402-signed-node";
        let url = "https://x402-node.example.com";
        let x402 = X402Pricing {
            pay_to: "rLegitPayTo1111111111111111111111".to_string(),
            price_drops: 1000,
            asset: "XRP".to_string(),
            facilitator_url: "https://fac.example.com".to_string(),
        };
        let sig = sign_registration_full(
            &key,
            id,
            url,
            "eu-central",
            "relay",
            "x402",
            &["proofs", "validations"],
            Some(&x402),
            ts,
        );

        let valid_payload = json!({
            "id": id,
            "url": url,
            "region": "eu-central",
            "kind": "relay",
            "tier": "x402",
            "x402": x402,
            "capabilities": ["validations", "proofs"],
            "pub_key_hex": pk_hex,
            "timestamp": ts,
            "sig_hex": sig
        });
        let (status, body) = send_register(&app, &valid_payload).await;
        assert_eq!(status, StatusCode::OK, "body: {body}");

        // Replay of exact same timestamp must be rejected (409).
        let (replay_status, _) = send_register(&app, &valid_payload).await;
        assert_eq!(replay_status, StatusCode::CONFLICT);

        // Mutating x402.pay_to with same signature must fail 401.
        let mut mutated_x402 = valid_payload.clone();
        mutated_x402["x402"]["pay_to"] = json!("rAttackerPayTo99999999999999999");
        let (s_x402, _) = send_register(&app, &mutated_x402).await;
        assert_eq!(s_x402, StatusCode::UNAUTHORIZED);

        // Mutating kind with same signature must fail 401.
        let mut mutated_kind = valid_payload.clone();
        mutated_kind["kind"] = json!("wallet-ws");
        let (s_kind, _) = send_register(&app, &mutated_kind).await;
        assert_eq!(s_kind, StatusCode::UNAUTHORIZED);

        // Mutating capabilities with same signature must fail 401.
        let mut mutated_caps = valid_payload.clone();
        mutated_caps["capabilities"] = json!(["proofs", "submit"]);
        let (s_caps, _) = send_register(&app, &mutated_caps).await;
        assert_eq!(s_caps, StatusCode::UNAUTHORIZED);

        // URL with '|' or query/fragment must be rejected 400.
        assert!(parse_and_validate_https_url("https://relay.example.com/a|b").is_err());
        assert!(parse_and_validate_https_url("https://relay.example.com?foo=bar").is_err());
        assert!(parse_and_validate_https_url("https://relay.example.com#frag").is_err());
    }

    #[tokio::test]
    async fn ipv6_slash_48_shares_rate_limit_and_per_operator_cap_enforced() {
        let state = test_state();
        let ip1: IpAddr = "2001:db8:abcd:0001::1".parse().unwrap();
        let ip2: IpAddr = "2001:db8:abcd:ffff::99".parse().unwrap();
        let ip_other: IpAddr = "2001:db8:abce:0001::1".parse().unwrap();

        let h = HeaderMap::new();
        let norm1 = extract_register_client_ip(
            Some(&ConnectInfo(SocketAddr::new(ip1, 12345))),
            &h,
        );
        let norm2 = extract_register_client_ip(
            Some(&ConnectInfo(SocketAddr::new(ip2, 54321))),
            &h,
        );
        let norm_other = extract_register_client_ip(
            Some(&ConnectInfo(SocketAddr::new(ip_other, 12345))),
            &h,
        );
        assert_eq!(norm1, norm2, "same /48 must share rate limit bucket");
        assert_ne!(norm1, norm_other, "different /48 must have distinct buckets");

        let now = now_unix_secs();
        for _ in 0..REGISTER_RATE_LIMIT_MAX_REQS {
            assert!(state.check_register_rate_limit(norm1, now).await);
        }
        assert!(!state.check_register_rate_limit(norm2, now).await);

        // Per-operator-key cap enforcement.
        let app = build_router(test_state());
        let (key, pk_hex) = generate_ed25519_keypair();
        for i in 0..MAX_NODES_PER_OPERATOR_KEY {
            let id = format!("op-node-{i}");
            let url = format!("https://node-{i}.op{i}.example.com");
            let sig = sign_registration(&key, &id, &url, "eu-central", "free", now);
            let payload = json!({
                "id": id,
                "url": url,
                "region": "eu-central",
                "kind": "relay",
                "tier": "free",
                "pub_key_hex": pk_hex,
                "timestamp": now,
                "sig_hex": sig
            });
            let (status, body) = send_register(&app, &payload).await;
            assert_eq!(status, StatusCode::OK, "i={i} body={body}");
        }
        let extra_id = "op-node-overflow";
        let extra_url = "https://overflow.extra.example.com";
        let extra_sig = sign_registration(&key, extra_id, extra_url, "eu-central", "free", now);
        let extra_payload = json!({
            "id": extra_id,
            "url": extra_url,
            "region": "eu-central",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk_hex,
            "timestamp": now,
            "sig_hex": extra_sig
        });
        let (overflow_status, _) = send_register(&app, &extra_payload).await;
        assert_eq!(overflow_status, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn probe_cycle_completes_promptly_when_community_dns_fails() {
        let mut seed = MeshNode::from_parts(
            "seed-test".to_string(),
            "https://127.0.0.1".to_string(),
            "relay".to_string(),
            "eu-central".to_string(),
            "free".to_string(),
            None,
            vec![],
            None,
        );
        seed.is_seed = true;
        let mut nodes = vec![seed];
        for i in 0..20 {
            nodes.push(MeshNode::from_parts(
                format!("bad-dns-{i}"),
                format!("https://nonexistent-{i}.invalid"),
                "relay".to_string(),
                "eu-central".to_string(),
                "free".to_string(),
                None,
                vec![],
                Some("11".repeat(32)),
            ));
        }
        let state = Arc::new(AppState::new(Network::Mainnet, nodes));
        let res = tokio::time::timeout(Duration::from_secs(5), run_probe_cycle(&state)).await;
        assert!(res.is_ok(), "probe cycle must complete within bounded timeout");
        assert_eq!(state.probe_cycles_total.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn existing_node_url_update_enforces_apex_domain_cap() {
        let state = test_state();
        let app = build_router(Arc::clone(&state));
        let ts = now_unix_secs();

        // Register MAX_NODES_PER_APEX_DOMAIN (8) nodes on victim.example using distinct keys.
        let mut first_key_and_pk = None;
        for i in 0..MAX_NODES_PER_APEX_DOMAIN {
            let (key, pk_hex) = generate_ed25519_keypair();
            let id = format!("apex-node-{i}");
            let url = format!("https://n{i}.victim.example");
            let sig = sign_registration(&key, &id, &url, "eu-central", "free", ts);
            let payload = json!({
                "id": id,
                "url": url,
                "region": "eu-central",
                "kind": "relay",
                "tier": "free",
                "pub_key_hex": pk_hex,
                "timestamp": ts,
                "sig_hex": sig
            });
            let (status, body) = send_register(&app, &payload).await;
            assert_eq!(status, StatusCode::OK, "i={i} body={body}");
            if i == 0 {
                first_key_and_pk = Some((key, pk_hex));
            }
        }

        // Register a 9th node on a different apex domain under a new key.
        let (key9, pk9) = generate_ed25519_keypair();
        let id9 = "apex-node-other";
        let url9 = "https://other.example.net";
        let sig9 = sign_registration(&key9, id9, url9, "eu-central", "free", ts);
        let payload9 = json!({
            "id": id9,
            "url": url9,
            "region": "eu-central",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk9,
            "timestamp": ts,
            "sig_hex": sig9
        });
        let (s9, b9) = send_register(&app, &payload9).await;
        assert_eq!(s9, StatusCode::OK, "body: {b9}");

        // Attempt to move the 9th node onto victim.example via update -> must be 429.
        let ts_move = ts + 1;
        let move_url = "https://n9.victim.example";
        let sig_move = sign_registration(&key9, id9, move_url, "eu-central", "free", ts_move);
        let payload_move = json!({
            "id": id9,
            "url": move_url,
            "region": "eu-central",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk9,
            "timestamp": ts_move,
            "sig_hex": sig_move
        });
        let (status_move, body_move) = send_register(&app, &payload_move).await;
        assert_eq!(
            status_move,
            StatusCode::TOO_MANY_REQUESTS,
            "expected 429 on apex bypass update, got {status_move}: {body_move}"
        );
        // Verify the 9th node's URL was NOT mutated.
        {
            let guard = state.nodes.read().await;
            assert_eq!(guard.get(id9).unwrap().url, url9);
        }

        // Updating one of the existing 8 nodes within the SAME apex domain must still succeed.
        let (key0, pk0) = first_key_and_pk.unwrap();
        let same_apex_url = "https://n0-v2.victim.example";
        let sig_same_apex =
            sign_registration(&key0, "apex-node-0", same_apex_url, "eu-central", "free", ts + 1);
        let payload_same_apex = json!({
            "id": "apex-node-0",
            "url": same_apex_url,
            "region": "eu-central",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk0,
            "timestamp": ts + 1,
            "sig_hex": sig_same_apex
        });
        let (status_same, body_same) = send_register(&app, &payload_same_apex).await;
        assert_eq!(status_same, StatusCode::OK, "body: {body_same}");
    }

    #[tokio::test]
    async fn existing_node_update_preserves_eviction_timers_for_unhealthy_nodes() {
        let state = test_state();
        let app = build_router(Arc::clone(&state));
        let (key, pk_hex) = generate_ed25519_keypair();
        let ts = now_unix_secs();
        let id = "evict-timer-node";
        let url1 = "https://dead1.example.com";

        let sig1 = sign_registration(&key, id, url1, "eu-central", "free", ts);
        let payload1 = json!({
            "id": id,
            "url": url1,
            "region": "eu-central",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk_hex,
            "timestamp": ts,
            "sig_hex": sig1
        });
        let (s1, _) = send_register(&app, &payload1).await;
        assert_eq!(s1, StatusCode::OK);

        // Age the never-healthy node to just before eviction.
        let old_ts = ts.saturating_sub(EVICT_NEVER_HEALTHY_AFTER_SECS - 1);
        {
            let mut guard = state.nodes.write().await;
            let n = guard.get_mut(id).unwrap();
            n.healthy = false;
            n.last_healthy_at = 0;
            n.registered_at = old_ts;
            n.unhealthy_since = Some(old_ts);
        }

        // Toggle URL path -> must NOT reset registered_at or unhealthy_since.
        let ts2 = ts + 1;
        let url2 = "https://dead1.example.com/v2";
        let sig2 = sign_registration(&key, id, url2, "eu-central", "free", ts2);
        let payload2 = json!({
            "id": id,
            "url": url2,
            "region": "eu-central",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk_hex,
            "timestamp": ts2,
            "sig_hex": sig2
        });
        let (s2, b2) = send_register(&app, &payload2).await;
        assert_eq!(s2, StatusCode::OK, "body: {b2}");
        {
            let guard = state.nodes.read().await;
            let n = guard.get(id).unwrap();
            assert_eq!(n.registered_at, old_ts, "registered_at must not be reset on URL toggle");
            assert_eq!(
                n.unhealthy_since,
                Some(old_ts),
                "unhealthy_since must not be reset on URL toggle"
            );
            assert_eq!(n.last_healthy_at, 0);
        }

        // Same-URL metadata refresh while unhealthy -> also must NOT reset registered_at or unhealthy_since.
        let ts3 = ts + 2;
        let sig3 = sign_registration(&key, id, url2, "us-east", "free", ts3);
        let payload3 = json!({
            "id": id,
            "url": url2,
            "region": "us-east",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk_hex,
            "timestamp": ts3,
            "sig_hex": sig3
        });
        let (s3, b3) = send_register(&app, &payload3).await;
        assert_eq!(s3, StatusCode::OK, "body: {b3}");
        {
            let guard = state.nodes.read().await;
            let n = guard.get(id).unwrap();
            assert_eq!(n.registered_at, old_ts, "registered_at must not be reset on refresh");
            assert_eq!(
                n.unhealthy_since,
                Some(old_ts),
                "unhealthy_since must not be reset on refresh"
            );
        }
    }

    #[tokio::test]
    async fn probe_cycle_bounds_community_dns_fanout_by_community_sem() {
        use std::sync::atomic::AtomicUsize;

        let mut seed = MeshNode::from_parts(
            "seed-dns-isolated".to_string(),
            "https://seed.challenger.sh".to_string(),
            "relay".to_string(),
            "eu-central".to_string(),
            "free".to_string(),
            None,
            vec![],
            None,
        );
        seed.is_seed = true;
        let mut nodes = vec![seed];
        for i in 0..64 {
            nodes.push(MeshNode::from_parts(
                format!("comm-dns-{i}"),
                format!("https://slow-dns-{i}.example.com"),
                "relay".to_string(),
                "eu-central".to_string(),
                "free".to_string(),
                None,
                vec![],
                Some("22".repeat(32)),
            ));
        }

        let state = Arc::new(AppState::new(Network::Mainnet, nodes));
        let seed_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SEED_PROBES));
        let community_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));

        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak_in_flight = Arc::new(AtomicUsize::new(0));

        let in_flight_clone = Arc::clone(&in_flight);
        let peak_clone = Arc::clone(&peak_in_flight);
        let started = std::time::Instant::now();

        run_probe_cycle_with(
            &state,
            Arc::clone(&seed_sem),
            Arc::clone(&community_sem),
            Duration::from_secs(2),
            Duration::from_secs(5),
            move |health_url, is_seed| {
                let in_flight = Arc::clone(&in_flight_clone);
                let peak = Arc::clone(&peak_clone);
                async move {
                    if !is_seed {
                        let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(cur, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        in_flight.fetch_sub(1, Ordering::SeqCst);
                        return Err("simulated slow community dns failure".to_string());
                    }
                    let parsed = parse_and_validate_https_url_inner(&health_url, true)?;
                    Ok((parsed, SocketAddr::from(([127, 0, 0, 1], 443))))
                }
            },
            |_parsed, _addr| async move {
                Ok(ProbeOutcome {
                    healthy: true,
                    peers: 10,
                    clients: 2,
                    latest_ledger_seq: 95_000_123,
                })
            },
        )
        .await;

        let elapsed = started.elapsed();
        let observed_peak = peak_in_flight.load(Ordering::SeqCst);
        assert!(
            observed_peak > 0 && observed_peak <= MAX_CONCURRENT_PROBES,
            "peak concurrent community DNS lookups ({observed_peak}) must be in 1..={MAX_CONCURRENT_PROBES}"
        );
        assert!(
            elapsed < PROBE_TIMEOUT,
            "probe cycle with seed isolation should complete well within PROBE_TIMEOUT (took {elapsed:?})"
        );
        assert_eq!(
            community_sem.available_permits(),
            MAX_CONCURRENT_PROBES,
            "all community_sem permits must be released"
        );
        let guard = state.nodes.read().await;
        assert!(
            guard.get("seed-dns-isolated").unwrap().healthy,
            "seed node must be marked healthy"
        );
    }

    #[tokio::test]
    async fn slow_loris_tls_handshake_does_not_stall_prober_or_leak_permits() {
        use tokio::io::AsyncWriteExt;

        // Spawn 20 local TCP servers that accept connections and trickle 1 byte every 500ms
        // during TLS handshake to simulate a slow-loris TLS attack.
        let mut addrs = Vec::with_capacity(20);
        let mut server_tasks = Vec::with_capacity(20);
        for _ in 0..20 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind slow-loris listener");
            let addr = listener.local_addr().unwrap();
            addrs.push(addr);
            server_tasks.push(tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        for _ in 0..60 {
                            if sock.write_all(&[0x16]).await.is_err() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(500)).await;
                        }
                    });
                }
            }));
        }

        let mut seed = MeshNode::from_parts(
            "seed-healthy".to_string(),
            "https://seed.challenger.sh".to_string(),
            "relay".to_string(),
            "eu-central".to_string(),
            "free".to_string(),
            None,
            vec![],
            None,
        );
        seed.is_seed = true;
        let mut nodes = vec![seed];
        for i in 0..20 {
            nodes.push(MeshNode::from_parts(
                format!("slow-loris-{i}"),
                format!("https://slow-{i}.example.com"),
                "relay".to_string(),
                "eu-central".to_string(),
                "free".to_string(),
                None,
                vec![],
                Some("33".repeat(32)),
            ));
        }

        let state = Arc::new(AppState::new(Network::Mainnet, nodes));
        let seed_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SEED_PROBES));
        let community_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));
        let connector = Arc::new(SslConnector::builder(SslMethod::tls()).unwrap().build());
        let addr_map: Arc<HashMap<String, SocketAddr>> = Arc::new(
            addrs
                .iter()
                .enumerate()
                .map(|(i, &a)| (format!("https://slow-{i}.example.com/health"), a))
                .collect(),
        );

        let probe_timeout = Duration::from_secs(1);
        let cycle_timeout = Duration::from_secs(2);
        let started = std::time::Instant::now();

        run_probe_cycle_with(
            &state,
            Arc::clone(&seed_sem),
            Arc::clone(&community_sem),
            probe_timeout,
            cycle_timeout,
            {
                let addr_map = Arc::clone(&addr_map);
                move |health_url, is_seed| {
                    let addr_map = Arc::clone(&addr_map);
                    async move {
                        let parsed = parse_and_validate_https_url_inner(&health_url, is_seed)?;
                        if is_seed {
                            return Ok((parsed, SocketAddr::from(([127, 0, 0, 1], 443))));
                        }
                        let addr = *addr_map
                            .get(&health_url)
                            .ok_or_else(|| "missing slow-loris addr".to_string())?;
                        Ok((parsed, addr))
                    }
                }
            },
            {
                let connector = Arc::clone(&connector);
                move |parsed, target_addr| {
                    let connector = Arc::clone(&connector);
                    async move {
                        if parsed.host == "seed.challenger.sh" {
                            return Ok(ProbeOutcome {
                                healthy: true,
                                peers: 15,
                                clients: 4,
                                latest_ledger_seq: 95_000_555,
                            });
                        }
                        probe_https_health_resolved_async(&connector, &parsed, target_addr).await
                    }
                }
            },
        )
        .await;

        let elapsed = started.elapsed();
        for t in server_tasks {
            t.abort();
        }

        assert!(
            elapsed <= cycle_timeout + Duration::from_secs(1),
            "run_probe_cycle must complete within bounded cycle deadline (took {elapsed:?})"
        );
        assert_eq!(
            community_sem.available_permits(),
            MAX_CONCURRENT_PROBES,
            "all community_sem permits must be released after slow-loris timeouts"
        );
        assert_eq!(
            seed_sem.available_permits(),
            MAX_CONCURRENT_SEED_PROBES,
            "all seed_sem permits must be released"
        );
        let guard = state.nodes.read().await;
        assert!(
            guard.get("seed-healthy").unwrap().healthy,
            "healthy seed must be marked healthy despite slow-loris community nodes"
        );
        for i in 0..20 {
            assert!(
                !guard.get(&format!("slow-loris-{i}")).unwrap().healthy,
                "slow-loris-{i} must be marked unhealthy"
            );
        }
    }

    #[tokio::test]
    async fn stale_probe_result_for_old_url_is_discarded_after_url_change() {
        use tokio::sync::Notify;

        let state = Arc::new(AppState::new(Network::Mainnet, vec![]));
        let app = build_router(Arc::clone(&state));
        let (key, pk_hex) = generate_ed25519_keypair();
        let ts = now_unix_secs();
        let id = "race-url-node";
        let old_url = "https://old-healthy.example.com";

        let sig1 = sign_registration(&key, id, old_url, "eu-central", "free", ts);
        let payload1 = json!({
            "id": id,
            "url": old_url,
            "region": "eu-central",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk_hex,
            "timestamp": ts,
            "sig_hex": sig1
        });
        let (s1, b1) = send_register(&app, &payload1).await;
        assert_eq!(s1, StatusCode::OK, "body: {b1}");

        let probe_started = Arc::new(Notify::new());
        let allow_probe_finish = Arc::new(Notify::new());
        let state_for_probe = Arc::clone(&state);
        let started_clone = Arc::clone(&probe_started);
        let finish_clone = Arc::clone(&allow_probe_finish);

        let probe_task = tokio::spawn(async move {
            let seed_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SEED_PROBES));
            let community_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));
            run_probe_cycle_with(
                &state_for_probe,
                seed_sem,
                community_sem,
                Duration::from_secs(5),
                Duration::from_secs(7),
                |health_url, is_seed| async move {
                    let parsed = parse_and_validate_https_url_inner(&health_url, is_seed)?;
                    Ok((parsed, SocketAddr::from(([127, 0, 0, 1], 443))))
                },
                move |_parsed, _addr| {
                    let started = Arc::clone(&started_clone);
                    let finish = Arc::clone(&finish_clone);
                    async move {
                        started.notify_one();
                        finish.notified().await;
                        Ok(ProbeOutcome {
                            healthy: true,
                            peers: 42,
                            clients: 9,
                            latest_ledger_seq: 95_123_456,
                        })
                    }
                },
            )
            .await;
        });

        // Wait until the probe for old_url is in flight.
        probe_started.notified().await;

        // Swap the node's URL while the old_url probe is still in flight.
        let new_url = "https://new-unverified.example.com";
        let ts2 = ts + 1;
        let sig2 = sign_registration(&key, id, new_url, "eu-central", "free", ts2);
        let payload2 = json!({
            "id": id,
            "url": new_url,
            "region": "eu-central",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": pk_hex,
            "timestamp": ts2,
            "sig_hex": sig2
        });
        let (s2, b2) = send_register(&app, &payload2).await;
        assert_eq!(s2, StatusCode::OK, "body: {b2}");

        // Let the stale probe for old_url complete with healthy=true.
        allow_probe_finish.notify_one();
        probe_task.await.unwrap();

        // Stale probe result MUST be discarded: new_url remains unhealthy with eviction timer intact.
        let guard = state.nodes.read().await;
        let node = guard.get(id).unwrap();
        assert_eq!(node.url, new_url);
        assert_eq!(node.url_generation, 1);
        assert!(!node.healthy, "stale probe result must not mark new URL healthy");
        assert_eq!(node.peers, 0);
        assert_eq!(node.last_healthy_at, 0);
        assert!(node.unhealthy_since.is_some());
    }

    #[tokio::test]
    async fn queued_healthy_node_skipped_on_cycle_timeout_remains_healthy() {
        let now = now_unix_secs();
        let mut healthy_node = MeshNode::from_parts(
            "queued-healthy-node".to_string(),
            "https://healthy-queued.example.com".to_string(),
            "relay".to_string(),
            "eu-central".to_string(),
            "free".to_string(),
            None,
            vec![],
            Some("44".repeat(32)),
        );
        healthy_node.healthy = true;
        healthy_node.peers = 7;
        healthy_node.last_healthy_at = now;
        healthy_node.unhealthy_since = None;

        let state = Arc::new(AppState::new(Network::Mainnet, vec![healthy_node]));
        let seed_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SEED_PROBES));
        // Create a 1-permit community semaphore and hold its only permit to simulate
        // all slots saturated by slow probes until cycle_timeout expires.
        let community_sem = Arc::new(Semaphore::new(1));
        let _held_permit = community_sem.clone().acquire_owned().await.unwrap();

        run_probe_cycle_with(
            &state,
            seed_sem,
            Arc::clone(&community_sem),
            Duration::from_millis(500),
            Duration::from_millis(100),
            |health_url, is_seed| async move {
                let parsed = parse_and_validate_https_url_inner(&health_url, is_seed)?;
                Ok((parsed, SocketAddr::from(([127, 0, 0, 1], 443))))
            },
            |_parsed, _addr| async move { Err("should not run while semaphore saturated".to_string()) },
        )
        .await;

        let guard = state.nodes.read().await;
        let node = guard.get("queued-healthy-node").unwrap();
        assert!(
            node.healthy,
            "queued healthy node skipped due to semaphore saturation must remain healthy"
        );
        assert_eq!(node.peers, 7);
        assert_eq!(node.unhealthy_since, None);
    }

    #[tokio::test]
    async fn slow_dns_plus_hanging_probe_marks_node_unhealthy_not_skipped_busy() {
        let now = now_unix_secs();
        let mut node = MeshNode::from_parts(
            "slow-dns-hanging-node".to_string(),
            "https://slow-hang.example.com".to_string(),
            "relay".to_string(),
            "eu-central".to_string(),
            "free".to_string(),
            None,
            vec![],
            Some("55".repeat(32)),
        );
        node.healthy = true;
        node.peers = 12;
        node.last_healthy_at = now;
        node.unhealthy_since = None;

        let state = Arc::new(AppState::new(Network::Mainnet, vec![node]));
        let seed_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SEED_PROBES));
        let community_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES));

        // Resolver takes 80ms and prober hangs beyond probe_timeout (150ms), while
        // cycle_timeout (180ms) < 80ms + 150ms. Once admitted, the active probe MUST
        // finish under its own probe_timeout and mark the node unhealthy (not SkippedBusy).
        run_probe_cycle_with(
            &state,
            seed_sem,
            community_sem,
            Duration::from_millis(150),
            Duration::from_millis(180),
            |health_url, is_seed| async move {
                tokio::time::sleep(Duration::from_millis(80)).await;
                let parsed = parse_and_validate_https_url_inner(&health_url, is_seed)?;
                Ok((parsed, SocketAddr::from(([127, 0, 0, 1], 443))))
            },
            |_parsed, _addr| async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(ProbeOutcome {
                    healthy: true,
                    peers: 12,
                    clients: 0,
                    latest_ledger_seq: 100,
                })
            },
        )
        .await;

        let guard = state.nodes.read().await;
        let updated = guard.get("slow-dns-hanging-node").unwrap();
        assert!(
            !updated.healthy,
            "active slow/hanging probe must mark node unhealthy, never SkippedBusy"
        );
        assert!(
            updated.unhealthy_since.is_some(),
            "unhealthy_since must start on active probe timeout"
        );
    }

    #[tokio::test]
    async fn last_checked_at_sorting_prevents_slow_loris_starvation_of_new_community_nodes() {
        let now = now_unix_secs();
        let mut nodes = Vec::new();
        for i in 0..4u32 {
            let mut slow = MeshNode::from_parts(
                format!("aaa-slow-{i}"),
                format!("https://slow-{i}.example.com"),
                "relay".to_string(),
                "eu-central".to_string(),
                "free".to_string(),
                None,
                vec![],
                Some(format!("{:02x}", i + 1).repeat(32)),
            );
            slow.last_checked_at = now;
            nodes.push(slow);
        }
        // Newly registered legitimate node has last_checked_at == 0 (even with lexically later id).
        let fresh = MeshNode::from_parts(
            "zzz-fresh-legit".to_string(),
            "https://fresh-legit.example.com".to_string(),
            "relay".to_string(),
            "eu-central".to_string(),
            "free".to_string(),
            None,
            vec![],
            Some("99".repeat(32)),
        );
        nodes.push(fresh);

        let state = Arc::new(AppState::new(Network::Mainnet, nodes));
        let seed_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SEED_PROBES));
        // Only 2 community permits: without last_checked_at sorting, slow nodes would
        // monopolize permits; with ascending last_checked_at, zzz-fresh-legit runs first.
        let community_sem = Arc::new(Semaphore::new(2));

        run_probe_cycle_with(
            &state,
            seed_sem,
            community_sem,
            Duration::from_millis(120),
            Duration::from_millis(80),
            |health_url, is_seed| async move {
                let parsed = parse_and_validate_https_url_inner(&health_url, is_seed)?;
                Ok((parsed, SocketAddr::from(([127, 0, 0, 1], 443))))
            },
            |parsed, _addr| async move {
                if parsed.host.starts_with("slow-") {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                Ok(ProbeOutcome {
                    healthy: true,
                    peers: 15,
                    clients: 2,
                    latest_ledger_seq: 109_000_000,
                })
            },
        )
        .await;

        let guard = state.nodes.read().await;
        let fresh_node = guard.get("zzz-fresh-legit").unwrap();
        assert!(
            fresh_node.healthy,
            "newly registered community node must be prioritized by last_checked_at and marked healthy"
        );
        assert_eq!(fresh_node.peers, 15);
    }

    #[tokio::test]
    async fn url_toggle_and_stale_discard_cannot_starve_sorted_probe_admission() {
        use tokio::sync::Notify;

        let state = Arc::new(AppState::new(Network::Mainnet, vec![]));
        let app = build_router(Arc::clone(&state));
        let (slow_key, slow_pk) = generate_ed25519_keypair();
        let (legit_key, legit_pk) = generate_ed25519_keypair();
        let base_ts = now_unix_secs();

        // Register 4 slow-loris community nodes with lexically minimal IDs and 1 fast legit node.
        for i in 0..4u32 {
            let id = format!("---slow-{i}");
            let url = format!("https://slow-{i}.example.com/v0");
            let sig = sign_registration(&slow_key, &id, &url, "eu-central", "free", base_ts);
            let payload = json!({
                "id": id,
                "url": url,
                "region": "eu-central",
                "kind": "relay",
                "tier": "free",
                "pub_key_hex": slow_pk,
                "timestamp": base_ts,
                "sig_hex": sig
            });
            let (status, body) = send_register(&app, &payload).await;
            assert_eq!(status, StatusCode::OK, "register {id}: {body}");
        }

        let legit_id = "zzz-legit";
        let legit_url = "https://legit.example.com";
        let legit_sig =
            sign_registration(&legit_key, legit_id, legit_url, "eu-central", "free", base_ts);
        let legit_payload = json!({
            "id": legit_id,
            "url": legit_url,
            "region": "eu-central",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": legit_pk,
            "timestamp": base_ts,
            "sig_hex": legit_sig
        });
        let (status, body) = send_register(&app, &legit_payload).await;
        assert_eq!(status, StatusCode::OK, "register {legit_id}: {body}");

        // Cycle 1: 2 community permits. While slow probes are in flight, toggle all 4 slow
        // nodes' URLs (triggering stale-result discard), then toggle them again post-cycle.
        let slow_started = Arc::new(Notify::new());
        let state_c1 = Arc::clone(&state);
        let slow_started_c1 = Arc::clone(&slow_started);
        let c1_task = tokio::spawn(async move {
            let seed_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SEED_PROBES));
            let community_sem = Arc::new(Semaphore::new(2));
            run_probe_cycle_with(
                &state_c1,
                seed_sem,
                community_sem,
                Duration::from_millis(120),
                Duration::from_millis(80),
                |health_url, is_seed| async move {
                    let parsed = parse_and_validate_https_url_inner(&health_url, is_seed)?;
                    Ok((parsed, SocketAddr::from(([127, 0, 0, 1], 443))))
                },
                move |parsed, _addr| {
                    let slow_started = Arc::clone(&slow_started_c1);
                    async move {
                        if parsed.host.starts_with("slow-") {
                            slow_started.notify_one();
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                        Ok(ProbeOutcome {
                            healthy: true,
                            peers: 15,
                            clients: 2,
                            latest_ledger_seq: 110_000_000,
                        })
                    }
                },
            )
            .await;
        });

        slow_started.notified().await;

        // In-flight URL toggle on all 4 slow nodes.
        let ts_inflight = base_ts + 1;
        for i in 0..4u32 {
            let id = format!("---slow-{i}");
            let url = format!("https://slow-{i}.example.com/v1");
            let sig = sign_registration(&slow_key, &id, &url, "eu-central", "free", ts_inflight);
            let payload = json!({
                "id": id,
                "url": url,
                "region": "eu-central",
                "kind": "relay",
                "tier": "free",
                "pub_key_hex": slow_pk,
                "timestamp": ts_inflight,
                "sig_hex": sig
            });
            let (status, body) = send_register(&app, &payload).await;
            assert_eq!(status, StatusCode::OK, "in-flight toggle {id}: {body}");
        }

        c1_task.await.unwrap();

        // Post-cycle URL toggle on all 4 slow nodes.
        let ts_post1 = base_ts + 2;
        for i in 0..4u32 {
            let id = format!("---slow-{i}");
            let url = format!("https://slow-{i}.example.com/v2");
            let sig = sign_registration(&slow_key, &id, &url, "eu-central", "free", ts_post1);
            let payload = json!({
                "id": id,
                "url": url,
                "region": "eu-central",
                "kind": "relay",
                "tier": "free",
                "pub_key_hex": slow_pk,
                "timestamp": ts_post1,
                "sig_hex": sig
            });
            let (status, body) = send_register(&app, &payload).await;
            assert_eq!(status, StatusCode::OK, "post-cycle toggle {id}: {body}");
        }

        // Verify that slow nodes probed in cycle 1 kept their non-zero probe scheduling state
        // even after stale-result discard and post-cycle URL toggle.
        {
            let guard = state.nodes.read().await;
            let advanced_slow = (0..4u32)
                .filter(|i| {
                    let n = guard.get(&format!("---slow-{i}")).unwrap();
                    n.last_probe_attempt_at > 0 && n.last_probe_cycle >= 1
                })
                .count();
            assert!(
                advanced_slow >= 1,
                "at least one slow node probed in cycle 1 must retain advanced probe scheduling state"
            );
        }

        // Run up to 2 more cycles (total 3 cycles x 2 permits = 6 slots for 5 nodes),
        // toggling slow URLs again after cycle 2. Legit node MUST be admitted and marked healthy.
        for cycle in 2..=3u64 {
            let seed_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SEED_PROBES));
            let community_sem = Arc::new(Semaphore::new(2));
            run_probe_cycle_with(
                &state,
                seed_sem,
                community_sem,
                Duration::from_millis(120),
                Duration::from_millis(80),
                |health_url, is_seed| async move {
                    let parsed = parse_and_validate_https_url_inner(&health_url, is_seed)?;
                    Ok((parsed, SocketAddr::from(([127, 0, 0, 1], 443))))
                },
                |parsed, _addr| async move {
                    if parsed.host.starts_with("slow-") {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                    Ok(ProbeOutcome {
                        healthy: true,
                        peers: 15,
                        clients: 2,
                        latest_ledger_seq: 110_000_000,
                    })
                },
            )
            .await;

            if cycle == 2 {
                let ts_post2 = base_ts + 3;
                for i in 0..4u32 {
                    let id = format!("---slow-{i}");
                    let url = format!("https://slow-{i}.example.com/v3");
                    let sig =
                        sign_registration(&slow_key, &id, &url, "eu-central", "free", ts_post2);
                    let payload = json!({
                        "id": id,
                        "url": url,
                        "region": "eu-central",
                        "kind": "relay",
                        "tier": "free",
                        "pub_key_hex": slow_pk,
                        "timestamp": ts_post2,
                        "sig_hex": sig
                    });
                    let (status, body) = send_register(&app, &payload).await;
                    assert_eq!(status, StatusCode::OK, "cycle 2 toggle {id}: {body}");
                }
            }
        }

        let guard = state.nodes.read().await;
        let legit = guard.get(legit_id).unwrap();
        assert!(
            legit.healthy,
            "legitimate node zzz-legit must be admitted and marked healthy despite slow-loris URL toggles"
        );
        assert_eq!(legit.peers, 15);
        assert!(legit.last_checked_at > 0);
        for i in 0..4u32 {
            assert!(
                !guard.get(&format!("---slow-{i}")).unwrap().healthy,
                "slow-loris node ---slow-{i} must remain unhealthy"
            );
        }
        drop(guard);

        // Also verify URL toggle on an already-checked node preserves last_checked_at.
        let prev_checked_at = state.nodes.read().await.get(legit_id).unwrap().last_checked_at;
        let ts_legit_swap = base_ts + 4;
        let legit_url2 = "https://legit.example.com/v2";
        let legit_sig2 = sign_registration(
            &legit_key,
            legit_id,
            legit_url2,
            "eu-central",
            "free",
            ts_legit_swap,
        );
        let legit_payload2 = json!({
            "id": legit_id,
            "url": legit_url2,
            "region": "eu-central",
            "kind": "relay",
            "tier": "free",
            "pub_key_hex": legit_pk,
            "timestamp": ts_legit_swap,
            "sig_hex": legit_sig2
        });
        let (status, body) = send_register(&app, &legit_payload2).await;
        assert_eq!(status, StatusCode::OK, "legit url toggle: {body}");
        let guard = state.nodes.read().await;
        let legit_after = guard.get(legit_id).unwrap();
        assert!(!legit_after.healthy, "URL change still resets healthy flag");
        assert_eq!(
            legit_after.last_checked_at, prev_checked_at,
            "URL change must not reset last_checked_at to 0"
        );
        assert!(
            legit_after.last_probe_attempt_at >= prev_checked_at,
            "URL change must preserve last_probe_attempt_at"
        );
    }

    #[tokio::test]
    async fn ssrf_blocks_teredo_6to4_and_ipv4_compatible_and_rate_limit_fails_closed() {
        for bad in [
            "https://[2001::1]/health",
            "https://[2002:7f00:0001::1]/health",
            "https://[::127.0.0.1]/health",
            "https://[::ffff:169.254.169.254]/health",
            "https://[64:ff9b:1::10.0.0.1]/health",
        ] {
            assert!(
                validate_https_public_url(bad).is_err(),
                "expected SSRF URL {bad} to be rejected"
            );
        }

        // Saturating the register rate-limit table with active IPs must fail closed
        // instead of clearing existing rate-limited attacker entries.
        let state = test_state();
        let now = 1_700_000_000u64;
        let attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        for _ in 0..REGISTER_RATE_LIMIT_MAX_REQS {
            assert!(state.check_register_rate_limit(attacker, now).await);
        }
        assert!(
            !state.check_register_rate_limit(attacker, now).await,
            "attacker should be rate-limited"
        );

        // Fill table to REGISTER_RATE_LIMIT_MAX_IPS with distinct active IPs.
        for i in 1..REGISTER_RATE_LIMIT_MAX_IPS {
            let ip = IpAddr::V4(Ipv4Addr::new(
                203,
                0,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ));
            let _ = state.check_register_rate_limit(ip, now).await;
        }
        // New legitimate IP beyond table capacity must NOT be locked out (bounded LRU evicts
        // an oldest non-saturated bucket), while existing rate-limited attacker MUST remain limited.
        let overflow_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 250));
        assert!(
            state.check_register_rate_limit(overflow_ip, now).await,
            "legitimate IP must not be locked out when rate-limit table is full"
        );
        assert!(
            !state.check_register_rate_limit(attacker, now).await,
            "existing rate-limited attacker must not be wiped by IP-rotation flood"
        );
    }

    #[tokio::test]
    async fn xff_ignored_by_default_no_cf_fallback_and_bounded_lru_no_lockout() {
        let docker_peer = ConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(172, 17, 0, 1)),
            12345,
        ));
        let state = test_state();
        let now = 1_700_000_000u64;

        // 1) Default flags (trust_cf=false, trust_xff=false): rotating X-Forwarded-For from
        // Docker bridge peer MUST be ignored, collapsing all requests to 172.17.0.1 and
        // throttling after REGISTER_RATE_LIMIT_MAX_REQS (20).
        for i in 0..REGISTER_RATE_LIMIT_MAX_REQS {
            let mut h = HeaderMap::new();
            h.insert(
                "x-forwarded-for",
                HeaderValue::from_str(&format!("198.51.100.{}", (i % 200) + 1)).unwrap(),
            );
            let client_ip =
                extract_register_client_ip_with_flags(Some(&docker_peer), &h, false, false);
            assert_eq!(client_ip, IpAddr::V4(Ipv4Addr::new(172, 17, 0, 1)));
            assert!(state.check_register_rate_limit(client_ip, now).await);
        }
        let mut h_over = HeaderMap::new();
        h_over.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.99"));
        let over_ip =
            extract_register_client_ip_with_flags(Some(&docker_peer), &h_over, false, false);
        assert_eq!(over_ip, IpAddr::V4(Ipv4Addr::new(172, 17, 0, 1)));
        assert!(
            !state.check_register_rate_limit(over_ip, now).await,
            "21st request with spoofed XFF must be throttled when XFF trust is off"
        );

        // 2) trust_cf=true: MUST NOT fall back to X-Forwarded-For when CF-Connecting-IP is
        // missing or duplicated, even if trust_xff is also set.
        let mut h_missing_cf = HeaderMap::new();
        h_missing_cf.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.55"));
        assert_eq!(
            extract_register_client_ip_with_flags(Some(&docker_peer), &h_missing_cf, true, true),
            IpAddr::V4(Ipv4Addr::new(172, 17, 0, 1))
        );

        let mut h_dup_cf = HeaderMap::new();
        h_dup_cf.append("cf-connecting-ip", HeaderValue::from_static("198.51.100.10"));
        h_dup_cf.append("cf-connecting-ip", HeaderValue::from_static("198.51.100.11"));
        h_dup_cf.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.55"));
        assert_eq!(
            extract_register_client_ip_with_flags(Some(&docker_peer), &h_dup_cf, true, true),
            IpAddr::V4(Ipv4Addr::new(172, 17, 0, 1))
        );

        // 3) Explicit opt-in trust_xff=true (with trust_cf=false) reads rightmost public XFF IP.
        let mut h_xff = HeaderMap::new();
        h_xff.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.77, 10.0.0.5"),
        );
        assert_eq!(
            extract_register_client_ip_with_flags(Some(&docker_peer), &h_xff, false, true),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))
        );

        // 4) Flooding 4,096 distinct keys must NOT lock out a legitimate IP, and table stays bounded.
        let state2 = test_state();
        for i in 0..REGISTER_RATE_LIMIT_MAX_IPS {
            let ip = IpAddr::V4(Ipv4Addr::new(
                203,
                0,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ));
            assert!(state2.check_register_rate_limit(ip, now).await);
        }
        let legit_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
        assert!(
            state2.check_register_rate_limit(legit_ip, now).await,
            "legitimate IP must not be locked out after 4096-key flood"
        );
        assert!(
            state2.register_rate_limits.lock().await.entries.len() <= REGISTER_RATE_LIMIT_MAX_IPS
        );
    }
}
