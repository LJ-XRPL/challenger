//! Rippled-compatible WebSocket & Wallet RPC surface for `challenger-light`.
//!
//! Enables mainstream XRPL wallets (Xaman, Crossmark, GemWallet, Joey, MetaMask
//! XRPL Snap, and `xrpl.js` dApps) to connect directly to a local zero-trust
//! Challenger light node over standard WebSocket JSON-RPC (`ws://127.0.0.1:6006`,
//! or `wss://` behind Tailscale Serve / a reverse proxy).
//!
//! Security & scalability model:
//! - Read-only SHAMap-verified queries + signed-blob `submit` broadcasts only
//!   (zero private keys, zero admin methods).
//! - Strict `Host` authority validation (rejects missing/duplicate Host, userinfo
//!   `@` smuggling, invalid ports, and non-loopback hosts unless explicitly allowed).
//! - Strict `Origin` validation (rejects duplicate/empty/`null` origins; allows
//!   loopback and wallet-extension schemes unless `--wallet-ws-allow-any-origin`).
//! - `Content-Type: application/json` enforced on HTTP POST RPC endpoints.
//! - Global concurrency semaphores (`conn_limit`, `http_sem`, `account_objects_sem`,
//!   `proof_sem`), `JoinSet` auto-abort on disconnect, 60s singleflight `FeeSettings`
//!   cache, periodic WS Ping + 90s idle timeout + 10s send timeout + 20s RPC timeout.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use axum::body::to_bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde_json::{json, Value};
use tokio::sync::{broadcast, Semaphore};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};
use xrpl_codec::json::stobject_to_json;
use xrpl_crypto::{AccountId, Hash256};
use xrpl_overlay::TMLedgerMapType;
use xrpl_tx_engine::Keylet;

use crate::{
    fetch_verified_proof_from_peers, handle_account_info, handle_ledger, handle_ledger_entry,
    handle_server_info, handle_submit, handle_tx, handle_tx_set, parse_ledger_selector,
    resolve_state_target_ledger, rpc_err, unix_now_secs, ClientState, PeerProofFailure,
};

/// Default bind address for `--wallet-ws`.
pub(crate) const DEFAULT_WALLET_WS_ADDR: &str = "127.0.0.1:6006";

/// Maximum concurrent wallet WebSocket connections.
const MAX_WS_CONNECTIONS: usize = 64;

/// Maximum concurrent HTTP POST requests on the wallet port.
const MAX_WALLET_HTTP_INFLIGHT: usize = 32;

/// Maximum concurrent `account_objects` / `account_lines` directory walks globally.
const MAX_ACCOUNT_OBJECTS_INFLIGHT: usize = 4;

/// Maximum concurrent object SHAMap proof fetches across all directory walks.
const MAX_OBJECT_PROOFS_INFLIGHT: usize = 16;

/// Maximum incoming WebSocket message / frame size (256 KiB).
const MAX_WS_MESSAGE_BYTES: usize = 256 * 1024;

/// Maximum `DirectoryNode` pages walked in a single `account_objects` / `account_lines` query.
const MAX_DIR_PAGES: usize = 16;

/// Maximum ledger objects fetched and SHAMap-verified per `account_objects` / `account_lines` call.
const MAX_ACCOUNT_OBJECTS_LIMIT: usize = 200;

/// Per-chunk batch size for parallel object proof fetches inside a directory walk.
const OBJECT_PROOF_BATCH_SIZE: usize = 4;

/// Periodic WebSocket ping interval (detects dead peers / keeps NATs alive).
const WS_PING_INTERVAL: Duration = Duration::from_secs(30);

/// Idle timeout before closing an unresponsive WebSocket client.
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// Maximum wall-clock time allowed for a single `socket.send(...)` (anti-slow-consumer).
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum wall-clock time allowed for a single wallet RPC command.
const WS_CMD_TIMEOUT: Duration = Duration::from_secs(20);

/// TTL for locally SHAMap-verified `FeeSettings` cache.
const FEE_CACHE_TTL: Duration = Duration::from_secs(60);

/// Default XRPL mainnet base fee in drops if `FeeSettings` is momentarily unavailable.
pub(crate) const DEFAULT_BASE_FEE_DROPS: u64 = 10;

/// Default XRPL mainnet base reserve in drops (1 XRP since Dec 2024).
pub(crate) const DEFAULT_RESERVE_BASE_DROPS: u64 = 1_000_000;

/// Default XRPL mainnet owner reserve increment in drops (0.2 XRP since Dec 2024).
pub(crate) const DEFAULT_RESERVE_INC_DROPS: u64 = 200_000;

/// Canonical `FeeSettings` SHAMap keylet (`SHA512Half(0x0065)`).
const FEE_SETTINGS_KEYLET: [u8; 32] = [
    0x4B, 0xC5, 0x0C, 0x9B, 0x0D, 0x85, 0x15, 0xD3, 0xEA, 0xAE, 0x1E, 0x74, 0xB2, 0x9A, 0x95, 0x80,
    0x43, 0x46, 0xC4, 0x91, 0xEE, 0x1A, 0x95, 0xBF, 0x25, 0xE4, 0xAA, 0xB8, 0x54, 0xA6, 0xA6, 0x51,
];

/// RippleState flag constants (rippled `LedgerFormats.h`).
const LSF_LOW_RESERVE: u32 = 0x0001_0000;
const LSF_HIGH_RESERVE: u32 = 0x0002_0000;
const LSF_LOW_AUTH: u32 = 0x0004_0000;
const LSF_HIGH_AUTH: u32 = 0x0008_0000;
const LSF_LOW_NO_RIPPLE: u32 = 0x0010_0000;
const LSF_HIGH_NO_RIPPLE: u32 = 0x0020_0000;
const LSF_LOW_FREEZE: u32 = 0x0040_0000;
const LSF_HIGH_FREEZE: u32 = 0x0080_0000;
const LSF_LOW_DEEP_FREEZE: u32 = 0x0200_0000;
const LSF_HIGH_DEEP_FREEZE: u32 = 0x0400_0000;

/// Cached SHAMap-verified `FeeSettings` values.
#[derive(Clone, Debug)]
pub(crate) struct CachedFeeSettings {
    pub base_fee: u64,
    pub reserve_base: u64,
    pub reserve_inc: u64,
    pub verified: bool,
    pub fetched_at: Instant,
}

/// Broadcast payload emitted whenever a new quorum-validated ledger header is verified.
#[derive(Clone, Debug)]
pub(crate) struct LedgerClosedEvent {
    pub ledger_seq: u32,
    pub ledger_hash: String,
    pub close_time: u32,
    pub validated_ledgers: String,
    pub fee_base: u64,
    pub reserve_base: u64,
    pub reserve_inc: u64,
}

impl LedgerClosedEvent {
    pub(crate) fn to_rippled_json(&self) -> Value {
        json!({
            "type": "ledgerClosed",
            "fee_base": self.fee_base,
            "fee_ref": 10,
            "ledger_hash": self.ledger_hash,
            "ledger_index": self.ledger_seq,
            "ledger_time": self.close_time,
            "reserve_base": self.reserve_base,
            "reserve_inc": self.reserve_inc,
            "txn_count": 0,
            "validated_ledgers": self.validated_ledgers,
            "challenger_proof": {
                "verified_locally": true,
                "quorum_validated": true,
            }
        })
    }
}

/// Maximum distinct client IPs tracked by the `--wallet-ws` rate limiter (prevents OOM).
const MAX_RATE_LIMIT_IPS: usize = 4096;

/// Idle eviction TTL for tracked IP rate-limit buckets.
const RATE_LIMIT_IP_TTL: Duration = Duration::from_secs(300);

/// General command burst capacity (tokens) and refill rate (tokens/sec) per IP / connection.
const GENERAL_BUCKET_CAPACITY: f64 = 60.0;
const GENERAL_BUCKET_REFILL_PER_SEC: f64 = 30.0;

/// Expensive command (`submit`, `tx_set`, `account_objects`, `account_lines`) burst capacity
/// and refill rate per IP / connection.
const EXPENSIVE_BUCKET_CAPACITY: f64 = 10.0;
const EXPENSIVE_BUCKET_REFILL_PER_SEC: f64 = 2.0;

/// Simple token bucket for per-IP and per-connection rate limiting.
#[derive(Clone, Debug)]
struct TokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(capacity: f64, refill_per_sec: f64, now: Instant) -> Self {
        Self {
            tokens: capacity,
            capacity,
            refill_per_sec,
            last_refill: now,
        }
    }

    fn try_consume(&mut self, cost: f64, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
            self.last_refill = now;
        }
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

#[derive(Clone, Debug)]
struct ClientRateState {
    general: TokenBucket,
    expensive: TokenBucket,
    last_seen: Instant,
}

impl ClientRateState {
    fn new(now: Instant) -> Self {
        Self {
            general: TokenBucket::new(GENERAL_BUCKET_CAPACITY, GENERAL_BUCKET_REFILL_PER_SEC, now),
            expensive: TokenBucket::new(
                EXPENSIVE_BUCKET_CAPACITY,
                EXPENSIVE_BUCKET_REFILL_PER_SEC,
                now,
            ),
            last_seen: now,
        }
    }

    fn check_command(&mut self, command: &str, now: Instant) -> bool {
        self.last_seen = now;
        let expensive_cost = expensive_command_cost(command);
        if expensive_cost > 0.0 && !self.expensive.try_consume(expensive_cost, now) {
            return false;
        }
        self.general.try_consume(1.0, now)
    }
}

/// Returns the expensive-bucket token cost for high-cost wallet RPC commands.
fn expensive_command_cost(command: &str) -> f64 {
    match command {
        "tx_set" => 5.0,
        "submit" | "account_objects" | "account_lines" => 2.0,
        "tx" => 1.0,
        _ => 0.0,
    }
}

/// Bounded per-IP rate limiter for `--wallet-ws` HTTP POST and WebSocket traffic.
pub(crate) struct WalletRateLimiter {
    max_ips: usize,
    clients: StdMutex<HashMap<IpAddr, ClientRateState>>,
}

impl WalletRateLimiter {
    pub(crate) fn new(max_ips: usize) -> Self {
        Self {
            max_ips: max_ips.max(1),
            clients: StdMutex::new(HashMap::new()),
        }
    }

    pub(crate) fn check(&self, ip: IpAddr, command: &str, now: Instant) -> bool {
        let ip = normalize_client_ip(ip);
        let mut guard = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.contains_key(&ip) && guard.len() >= self.max_ips {
            // First evict idle entries past TTL.
            guard.retain(|_, st| now.saturating_duration_since(st.last_seen) < RATE_LIMIT_IP_TTL);
            // If still at capacity, evict the least-recently-seen IP to bound memory strictly.
            if guard.len() >= self.max_ips {
                if let Some((&oldest_ip, _)) = guard.iter().min_by_key(|(_, st)| st.last_seen) {
                    guard.remove(&oldest_ip);
                }
            }
        }
        let entry = guard.entry(ip).or_insert_with(|| ClientRateState::new(now));
        entry.check_command(command, now)
    }

    #[cfg(test)]
    fn tracked_ip_count(&self) -> usize {
        self.clients.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// Returns `true` when the peer socket address is loopback (`127.0.0.1`, `::1`, or
/// IPv4-mapped loopback `::ffff:127.0.0.1`).
fn is_loopback_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_loopback()
            } else {
                v6.is_loopback()
            }
        }
    }
}

/// Normalizes a client IP for rate-limit bucketing:
/// - Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to IPv4.
/// - Masks non-loopback IPv6 addresses to their `/64` prefix so direct IPv6 clients
///   cannot rotate interface IDs within a `/64` to bypass per-IP rate limits.
fn normalize_client_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else if v6.is_loopback() {
                IpAddr::V6(v6)
            } else {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        }
    }
}

/// Extracts the normalized client IP for rate limiting.
///
/// Trusts the rightmost non-loopback `X-Forwarded-For` entry ONLY when the peer socket is
/// loopback (`127.0.0.1` / `::1`); `CF-Connecting-IP` is intentionally ignored without opt-in
/// so clients behind non-Cloudflare loopback proxies (Caddy/nginx) cannot spoof it.
fn extract_client_ip(headers: &HeaderMap, peer_ip: IpAddr) -> IpAddr {
    if is_loopback_peer(peer_ip) {
        for hdr_val in headers.get_all("x-forwarded-for").iter().rev() {
            let Ok(raw) = hdr_val.to_str() else {
                continue;
            };
            for part in raw.rsplit(',') {
                if let Ok(ip) = part.trim().parse::<IpAddr>() {
                    if !is_loopback_peer(ip) {
                        return normalize_client_ip(ip);
                    }
                }
            }
        }
    }
    normalize_client_ip(peer_ip)
}

/// Infallible extractor for the peer's normalized IP address (falls back to loopback in
/// unit tests that invoke the router directly without `ConnectInfo`).
struct ClientIp(IpAddr);

#[axum::async_trait]
impl<S> FromRequestParts<S> for ClientIp
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let peer_ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        Ok(Self(extract_client_ip(&parts.headers, peer_ip)))
    }
}

/// Shared state for the wallet WebSocket server.
#[derive(Clone)]
pub(crate) struct WalletWsState {
    pub client: Arc<ClientState>,
    pub listen_addr: SocketAddr,
    pub allow_any_origin: bool,
    pub conn_limit: Arc<Semaphore>,
    pub http_limit: Arc<Semaphore>,
    pub rate_limiter: Arc<WalletRateLimiter>,
}

/// Builds the axum `Router` for the rippled-compatible wallet WebSocket server.
pub(crate) fn build_wallet_ws_router(
    client: Arc<ClientState>,
    listen_addr: SocketAddr,
    allow_any_origin: bool,
) -> Router {
    let ws_state = WalletWsState {
        client,
        listen_addr,
        allow_any_origin,
        conn_limit: Arc::new(Semaphore::new(MAX_WS_CONNECTIONS)),
        http_limit: Arc::new(Semaphore::new(MAX_WALLET_HTTP_INFLIGHT)),
        rate_limiter: Arc::new(WalletRateLimiter::new(MAX_RATE_LIMIT_IPS)),
    };
    Router::new()
        .route("/", get(ws_upgrade_handler).post(wallet_http_rpc_handler))
        .route("/ws", get(ws_upgrade_handler))
        .route("/rpc", post(wallet_http_rpc_handler))
        .layer(DefaultBodyLimit::max(MAX_WS_MESSAGE_BYTES))
        .with_state(ws_state)
}

/// Validates `Host`, `Origin`, and (for HTTP POST) `Content-Type` headers on incoming
/// wallet WebSocket / HTTP requests.
///
/// - Rejects missing or duplicate `Host` headers.
/// - Rejects malformed authorities (userinfo `@`, whitespace, control chars, invalid ports).
/// - When bound to loopback and `!allow_any_origin`, requires a loopback `Host` header.
/// - Rejects duplicate, empty, or `null` `Origin` headers; allows loopback and wallet
///   extension schemes unless `allow_any_origin` is explicitly set.
/// - When `require_json_content_type` is true, enforces a single `application/json`
///   `Content-Type` header (prevents simple cross-site POST CSRF).
pub(crate) fn validate_wallet_ws_headers(
    headers: &HeaderMap,
    listen_addr: SocketAddr,
    allow_any_origin: bool,
    require_json_content_type: bool,
) -> Result<(), (StatusCode, &'static str)> {
    // 1. Require exactly one Host header.
    let mut hosts = headers.get_all(header::HOST).iter();
    let Some(host_val) = hosts.next() else {
        return Err((StatusCode::BAD_REQUEST, "missing Host header"));
    };
    if hosts.next().is_some() {
        return Err((StatusCode::BAD_REQUEST, "duplicate Host header"));
    }
    let Ok(host_str) = host_val.to_str() else {
        return Err((StatusCode::BAD_REQUEST, "invalid Host header"));
    };
    let Some(parsed_host) = parse_strict_host_authority(host_str) else {
        return Err((StatusCode::BAD_REQUEST, "malformed Host authority"));
    };

    if listen_addr.ip().is_loopback() && !allow_any_origin && !is_loopback_host(parsed_host) {
        return Err((StatusCode::FORBIDDEN, "non-loopback Host header rejected"));
    }

    // 2. Validate Origin header if present (reject duplicates, empty, or "null").
    let mut origins = headers.get_all(header::ORIGIN).iter();
    if let Some(origin_val) = origins.next() {
        if origins.next().is_some() {
            return Err((StatusCode::FORBIDDEN, "duplicate Origin header"));
        }
        let Ok(origin) = origin_val.to_str() else {
            return Err((StatusCode::FORBIDDEN, "invalid Origin header"));
        };
        let trimmed = origin.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
            return Err((StatusCode::FORBIDDEN, "empty or null Origin rejected"));
        }
        if !allow_any_origin && !is_allowed_wallet_origin(trimmed) {
            return Err((
                StatusCode::FORBIDDEN,
                "origin rejected (pass --wallet-ws-allow-any-origin to allow web origins)",
            ));
        }
    }

    // 3. Enforce single application/json Content-Type on HTTP POST endpoints.
    if require_json_content_type {
        let mut cts = headers.get_all(header::CONTENT_TYPE).iter();
        let Some(ct_val) = cts.next() else {
            return Err((
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Content-Type: application/json required",
            ));
        };
        if cts.next().is_some() {
            return Err((StatusCode::BAD_REQUEST, "duplicate Content-Type header"));
        }
        let Ok(ct_str) = ct_val.to_str() else {
            return Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid Content-Type"));
        };
        let media_type = ct_str.split(';').next().unwrap_or("").trim();
        if !media_type.eq_ignore_ascii_case("application/json") {
            return Err((
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Content-Type: application/json required",
            ));
        }
    }

    Ok(())
}

/// Strictly parses an HTTP `Host` / URL authority `host[:port]` without allowing userinfo (`@`),
/// whitespace, slashes, control characters, trailing garbage after `[ipv6]`, or invalid ports.
fn parse_strict_host_authority(raw: &str) -> Option<&str> {
    if raw.is_empty()
        || raw.contains('@')
        || raw.contains('/')
        || raw.contains('\\')
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &raw[..=end + 1];
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Some(host);
        }
        let port_str = after.strip_prefix(':')?;
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let _port: u16 = port_str.parse().ok()?;
        return Some(host);
    }
    match raw.rsplit_once(':') {
        Some((host, port_str)) => {
            if host.is_empty() || host.contains(':') {
                return None;
            }
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let _port: u16 = port_str.parse().ok()?;
            Some(host)
        }
        None => Some(raw),
    }
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]"
}

fn is_allowed_wallet_origin(origin: &str) -> bool {
    let o = origin.trim();
    for scheme in [
        "chrome-extension://",
        "moz-extension://",
        "safari-web-extension://",
        "capacitor://",
        "ionic://",
        "app://",
    ] {
        if let Some(rest) = o.strip_prefix(scheme) {
            return !rest.is_empty()
                && !rest.contains('@')
                && !rest
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control());
        }
    }
    for prefix in ["http://", "https://"] {
        if let Some(rest) = o.strip_prefix(prefix) {
            // Origin must be strictly `scheme://authority` (no path/query/userinfo).
            if let Some(host) = parse_strict_host_authority(rest) {
                return is_loopback_host(host);
            }
        }
    }
    false
}

async fn ws_upgrade_handler(
    ws: WebSocketUpgrade,
    State(ws_state): State<WalletWsState>,
    ClientIp(client_ip): ClientIp,
    headers: HeaderMap,
) -> Response {
    if let Err((code, msg)) = validate_wallet_ws_headers(
        &headers,
        ws_state.listen_addr,
        ws_state.allow_any_origin,
        false,
    ) {
        return (code, msg).into_response();
    }
    if !ws_state
        .rate_limiter
        .check(client_ip, "ws_upgrade", Instant::now())
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "wallet WebSocket rate limit exceeded",
        )
            .into_response();
    }
    let Ok(permit) = ws_state.conn_limit.clone().try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "wallet WebSocket connection limit reached",
        )
            .into_response();
    };
    let rate_limiter = Arc::clone(&ws_state.rate_limiter);
    ws.max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            handle_ws_connection(socket, ws_state.client, rate_limiter, client_ip).await;
        })
}

async fn wallet_http_rpc_handler(
    State(ws_state): State<WalletWsState>,
    ClientIp(client_ip): ClientIp,
    headers: HeaderMap,
    body: String,
) -> Response {
    if let Err((code, msg)) = validate_wallet_ws_headers(
        &headers,
        ws_state.listen_addr,
        ws_state.allow_any_origin,
        true,
    ) {
        return (code, msg).into_response();
    }
    let Ok(_permit) = ws_state.http_limit.try_acquire() else {
        return rpc_err("tooBusy", "wallet RPC concurrency limit reached");
    };
    let Ok(req_val) = serde_json::from_str::<Value>(&body) else {
        return rpc_err("invalidRequest", "invalid JSON-RPC body");
    };
    let method = req_val
        .get("method")
        .or_else(|| req_val.get("command"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !ws_state
        .rate_limiter
        .check(client_ip, method, Instant::now())
    {
        return rpc_err("slowDown", "rate limit exceeded; slow down");
    }
    let param = req_val
        .get("params")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or_else(|| req_val.clone());

    ws_state.client.rpc_requests.fetch_add(1, Ordering::Relaxed);
    let result = match tokio::time::timeout(
        WS_CMD_TIMEOUT,
        dispatch_wallet_command(&ws_state.client, method, &param),
    )
    .await
    {
        Ok(val) => val,
        Err(_) => json!({
            "status": "error",
            "error": "timeout",
            "error_message": "RPC command timed out",
        }),
    };
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_string(&json!({ "result": result })).unwrap_or_default(),
    )
        .into_response()
}

async fn send_ws_timed(socket: &mut WebSocket, msg: Message) -> bool {
    matches!(
        tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(msg)).await,
        Ok(Ok(()))
    )
}

async fn handle_ws_connection(
    mut socket: WebSocket,
    state: Arc<ClientState>,
    rate_limiter: Arc<WalletRateLimiter>,
    client_ip: IpAddr,
) {
    // Lazy subscription: only subscribe to ledger_tx when client explicitly subscribes to "ledger".
    let mut ledger_rx: Option<broadcast::Receiver<LedgerClosedEvent>> = None;
    let mut ping_interval = tokio::time::interval(WS_PING_INTERVAL);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume immediate first tick.
    ping_interval.tick().await;
    let mut last_activity = Instant::now();
    let mut conn_rate = ClientRateState::new(Instant::now());

    debug!(ip = %client_ip, "wallet WebSocket client connected");

    loop {
        tokio::select! {
            biased;
            _ = ping_interval.tick() => {
                if last_activity.elapsed() >= WS_IDLE_TIMEOUT {
                    debug!("closing idle wallet WebSocket client");
                    let _ = send_ws_timed(&mut socket, Message::Close(None)).await;
                    break;
                }
                if !send_ws_timed(&mut socket, Message::Ping(Vec::new())).await {
                    break;
                }
            }
            ev = async {
                match ledger_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match ev {
                    Ok(ledger_ev) => {
                        let text = serde_json::to_string(&ledger_ev.to_rippled_json()).unwrap_or_default();
                        if !send_ws_timed(&mut socket, Message::Text(text)).await {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            maybe_msg = socket.recv() => {
                let msg = match maybe_msg {
                    Some(Ok(m)) => m,
                    Some(Err(e)) => {
                        debug!(error = %e, "wallet WebSocket receive error");
                        break;
                    }
                    None => break,
                };
                last_activity = Instant::now();
                match msg {
                    Message::Text(text) => {
                        if text.len() > MAX_WS_MESSAGE_BYTES {
                            let err = ws_error_frame(None, "invalidRequest", "message exceeds 256 KiB limit");
                            if !send_ws_timed(&mut socket, Message::Text(err.to_string())).await {
                                break;
                            }
                            continue;
                        }
                        let req: Value = match serde_json::from_str(&text) {
                            Ok(v) => v,
                            Err(e) => {
                                let err = ws_error_frame(None, "jsonInvalid", &format!("invalid JSON: {e}"));
                                if !send_ws_timed(&mut socket, Message::Text(err.to_string())).await {
                                    break;
                                }
                                continue;
                            }
                        };
                        let id = req.get("id").cloned();
                        let command = req
                            .get("command")
                            .or_else(|| req.get("method"))
                            .and_then(Value::as_str)
                            .unwrap_or("");

                        let now = Instant::now();
                        if !conn_rate.check_command(command, now)
                            || !rate_limiter.check(client_ip, command, now)
                        {
                            let err = ws_error_frame(
                                id,
                                "slowDown",
                                "rate limit exceeded; slow down",
                            );
                            if !send_ws_timed(&mut socket, Message::Text(err.to_string())).await {
                                break;
                            }
                            continue;
                        }

                        state.rpc_requests.fetch_add(1, Ordering::Relaxed);
                        let inner_res = match command {
                            "subscribe" => {
                                handle_ws_subscribe(&state, &req, &mut ledger_rx).await
                            }
                            "unsubscribe" => {
                                handle_ws_unsubscribe(&req, &mut ledger_rx)
                            }
                            _ => {
                                match tokio::time::timeout(
                                    WS_CMD_TIMEOUT,
                                    dispatch_wallet_command(&state, command, &req),
                                )
                                .await
                                {
                                    Ok(v) => v,
                                    Err(_) => json!({
                                        "status": "error",
                                        "error": "timeout",
                                        "error_message": "RPC command timed out",
                                    }),
                                }
                            }
                        };

                        let final_frame = wrap_ws_response(id, inner_res);
                        let payload = serde_json::to_string(&final_frame).unwrap_or_default();
                        if !send_ws_timed(&mut socket, Message::Text(payload)).await {
                            break;
                        }
                    }
                    Message::Ping(payload) => {
                        if !send_ws_timed(&mut socket, Message::Pong(payload)).await {
                            break;
                        }
                    }
                    Message::Pong(_) => {}
                    Message::Close(_) => break,
                    Message::Binary(_) => {
                        let err = ws_error_frame(None, "invalidRequest", "binary WebSocket frames not supported");
                        if !send_ws_timed(&mut socket, Message::Text(err.to_string())).await {
                            break;
                        }
                    }
                }
            }
        }
    }

    debug!("wallet WebSocket client disconnected");
}

pub(crate) fn ws_error_frame(id: Option<Value>, code: &str, message: &str) -> Value {
    let mut obj = json!({
        "status": "error",
        "type": "response",
        "error": code,
        "error_message": message,
    });
    if let Some(id_val) = id {
        obj["id"] = id_val;
    }
    obj
}

pub(crate) fn wrap_ws_response(id: Option<Value>, mut result: Value) -> Value {
    let is_error = result.get("status").and_then(Value::as_str) == Some("error")
        || result.get("error").is_some();
    if is_error {
        let code = result
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unknownError")
            .to_owned();
        let msg = result
            .get("error_message")
            .and_then(Value::as_str)
            .unwrap_or("request failed")
            .to_owned();
        let mut frame = ws_error_frame(id, &code, &msg);
        if let Some(proof) = result.get("challenger_proof") {
            frame["challenger_proof"] = proof.clone();
        }
        if let Some(exists) = result.get("exists") {
            frame["exists"] = exists.clone();
        }
        return frame;
    }
    if let Some(map) = result.as_object_mut() {
        map.remove("status");
    }
    let mut frame = json!({
        "status": "success",
        "type": "response",
        "result": result,
    });
    if let Some(id_val) = id {
        frame["id"] = id_val;
    }
    frame
}

pub(crate) async fn handle_ws_subscribe(
    state: &Arc<ClientState>,
    req: &Value,
    ledger_rx: &mut Option<broadcast::Receiver<LedgerClosedEvent>>,
) -> Value {
    let has_accounts = req
        .get("accounts")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
        || req
            .get("accounts_proposed")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());

    let mut wants_ledger = false;
    if let Some(streams) = req.get("streams").and_then(Value::as_array) {
        for s in streams {
            if s.as_str() == Some("ledger") {
                wants_ledger = true;
            }
        }
    }

    if has_accounts && !wants_ledger {
        return json!({
            "status": "error",
            "error": "notSupported",
            "error_message": "account transaction streams are not supported on 0-DB light nodes; subscribe to 'ledger' stream and poll account_info/tx",
        });
    }

    if wants_ledger {
        if ledger_rx.is_none() {
            *ledger_rx = Some(state.ledger_tx.subscribe());
        }
        let (base_fee, reserve_base, reserve_inc, _) = get_cached_fee_settings(state).await;
        let v = state.verifier.read().await;
        if let Some(h) = v.latest_quorum_header() {
            let range = validated_ledgers_range(&v);
            return json!({
                "status": "success",
                "fee_base": base_fee,
                "fee_ref": 10,
                "ledger_hash": hex::encode(h.hash).to_uppercase(),
                "ledger_index": h.ledger_seq,
                "ledger_time": h.close_time,
                "reserve_base": reserve_base,
                "reserve_inc": reserve_inc,
                "validated_ledgers": range,
                "challenger_proof": {
                    "verified_locally": true,
                    "quorum_validated": true,
                }
            });
        }
    }
    json!({ "status": "success" })
}

pub(crate) fn handle_ws_unsubscribe(
    req: &Value,
    ledger_rx: &mut Option<broadcast::Receiver<LedgerClosedEvent>>,
) -> Value {
    if let Some(streams) = req.get("streams").and_then(Value::as_array) {
        for s in streams {
            if s.as_str() == Some("ledger") {
                *ledger_rx = None;
            }
        }
    }
    json!({ "status": "success" })
}

/// Dispatches any rippled-compatible wallet RPC command and returns the inner `result` JSON object.
pub(crate) async fn dispatch_wallet_command(
    state: &Arc<ClientState>,
    command: &str,
    param: &Value,
) -> Value {
    match command {
        "ping" => json!({ "status": "success" }),
        "fee" => handle_fee_value(state).await,
        "server_state" => handle_server_state_value(state).await,
        "ledger_closed" => handle_ledger_closed_value(state).await,
        "ledger_current" => handle_ledger_current_value(state).await,
        "account_objects" => handle_account_objects_value(state, param).await,
        "account_lines" => handle_account_lines_value(state, param).await,
        "server_info" => response_to_result(handle_server_info(state).await).await,
        "ledger" => response_to_result(handle_ledger(state, param).await).await,
        "account_info" => response_to_result(handle_account_info(state, param).await).await,
        "ledger_entry" => response_to_result(handle_ledger_entry(state, param).await).await,
        "submit" => response_to_result(handle_submit(state, param).await).await,
        "tx" => response_to_result(handle_tx(state, param).await).await,
        "tx_set" => response_to_result(handle_tx_set(state, param).await).await,
        other => json!({
            "status": "error",
            "error": "unknownCmd",
            "error_message": format!(
                "unsupported command '{other}' (supported: ping, fee, server_info, server_state, ledger, ledger_closed, ledger_current, account_info, account_objects, account_lines, ledger_entry, submit, tx, tx_set, subscribe, unsubscribe)"
            )
        }),
    }
}

/// Extracts the inner `"result"` object from an existing `axum::response::Response`.
async fn response_to_result(resp: Response) -> Value {
    let bytes = match to_bytes(resp.into_body(), 4 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => {
            return json!({
                "status": "error",
                "error": "internal",
                "error_message": format!("failed to read RPC response body: {e}")
            });
        }
    };
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| {
        json!({
            "result": {
                "status": "error",
                "error": "internal",
                "error_message": "invalid internal JSON response"
            }
        })
    });
    parsed.get("result").cloned().unwrap_or(parsed)
}

pub(crate) fn validated_ledgers_range(v: &xrpl_light_core::LightVerifier) -> String {
    let recent = v.recent_quorum_headers(256);
    if recent.is_empty() {
        return "empty".to_owned();
    }
    let min_seq = recent.iter().map(|h| h.ledger_seq).min().unwrap_or(0);
    let max_seq = recent.iter().map(|h| h.ledger_seq).max().unwrap_or(0);
    if min_seq == max_seq {
        max_seq.to_string()
    } else {
        format!("{min_seq}-{max_seq}")
    }
}

/// Returns cached SHAMap-verified `(base_fee, reserve_base, reserve_inc, verified)` with
/// a 60s TTL and singleflight refresh lock (prevents P2P proof stampedes).
pub(crate) async fn get_cached_fee_settings(state: &Arc<ClientState>) -> (u64, u64, u64, bool) {
    if let Some(c) = state.fee_cache.read().await.as_ref() {
        if c.fetched_at.elapsed() < FEE_CACHE_TTL {
            return (c.base_fee, c.reserve_base, c.reserve_inc, c.verified);
        }
    }

    let _guard = state.fee_fetch_lock.lock().await;
    // Double-check after acquiring singleflight lock.
    if let Some(c) = state.fee_cache.read().await.as_ref() {
        if c.fetched_at.elapsed() < FEE_CACHE_TTL {
            return (c.base_fee, c.reserve_base, c.reserve_inc, c.verified);
        }
    }

    let (base_fee, reserve_base, reserve_inc, verified) =
        fetch_verified_fee_settings_live(state).await;
    if verified {
        *state.fee_cache.write().await = Some(CachedFeeSettings {
            base_fee,
            reserve_base,
            reserve_inc,
            verified,
            fetched_at: Instant::now(),
        });
    }
    (base_fee, reserve_base, reserve_inc, verified)
}

/// Non-blocking peek of the cached fee settings (for hot-path `LedgerClosedEvent` emission).
pub(crate) async fn peek_cached_fee_settings(state: &Arc<ClientState>) -> (u64, u64, u64) {
    if let Some(c) = state.fee_cache.read().await.as_ref() {
        return (c.base_fee, c.reserve_base, c.reserve_inc);
    }
    (
        DEFAULT_BASE_FEE_DROPS,
        DEFAULT_RESERVE_BASE_DROPS,
        DEFAULT_RESERVE_INC_DROPS,
    )
}

/// Fetches and SHAMap-verifies `FeeSettings` directly from peers.
async fn fetch_verified_fee_settings_live(state: &Arc<ClientState>) -> (u64, u64, u64, bool) {
    let target_hash = {
        let v = state.verifier.read().await;
        match v.latest_quorum_header() {
            Some(h) => h.hash,
            None => {
                return (
                    DEFAULT_BASE_FEE_DROPS,
                    DEFAULT_RESERVE_BASE_DROPS,
                    DEFAULT_RESERVE_INC_DROPS,
                    false,
                );
            }
        }
    };

    let key = FEE_SETTINGS_KEYLET;
    let Ok(proof) = fetch_verified_proof_from_peers(
        state,
        target_hash,
        key,
        TMLedgerMapType::LmAccountState,
        |v, resp| {
            v.verify_state_proof_bytes(
                &target_hash,
                resp.ledger_header.as_deref(),
                &key,
                &resp.path,
            )
        },
    )
    .await
    else {
        return (
            DEFAULT_BASE_FEE_DROPS,
            DEFAULT_RESERVE_BASE_DROPS,
            DEFAULT_RESERVE_INC_DROPS,
            false,
        );
    };

    let Some(entry) = proof.entry else {
        return (
            DEFAULT_BASE_FEE_DROPS,
            DEFAULT_RESERVE_BASE_DROPS,
            DEFAULT_RESERVE_INC_DROPS,
            false,
        );
    };
    let Ok(node) = stobject_to_json(&entry) else {
        return (
            DEFAULT_BASE_FEE_DROPS,
            DEFAULT_RESERVE_BASE_DROPS,
            DEFAULT_RESERVE_INC_DROPS,
            false,
        );
    };

    let base_fee =
        parse_fee_field(&node, "BaseFeeDrops", "BaseFee").unwrap_or(DEFAULT_BASE_FEE_DROPS);
    let reserve_base = parse_fee_field(&node, "ReserveBaseDrops", "ReserveBase")
        .unwrap_or(DEFAULT_RESERVE_BASE_DROPS);
    let reserve_inc = parse_fee_field(&node, "ReserveIncrementDrops", "ReserveIncrement")
        .unwrap_or(DEFAULT_RESERVE_INC_DROPS);

    (base_fee, reserve_base, reserve_inc, true)
}

fn parse_fee_field(node: &Value, drops_key: &str, legacy_key: &str) -> Option<u64> {
    if let Some(v) = node.get(drops_key) {
        if let Some(s) = v.as_str() {
            if let Ok(n) = s.parse::<u64>() {
                return Some(n);
            }
        }
        if let Some(n) = v.as_u64() {
            return Some(n);
        }
    }
    if let Some(v) = node.get(legacy_key) {
        if let Some(n) = v.as_u64() {
            return Some(n);
        }
        if let Some(s) = v.as_str() {
            if let Ok(n) = u64::from_str_radix(s, 16) {
                return Some(n);
            }
            if let Ok(n) = s.parse::<u64>() {
                return Some(n);
            }
        }
    }
    None
}

/// Formats the `fee` RPC payload from verified `FeeSettings` base fee drops.
///
/// Reports `open_ledger_fee` and `median_fee` equal to `base_fee` at reference level `256`
/// so `drops` and `levels` always satisfy `toDrops(level, base_fee)` without a fabricated
/// 1.2x markup (CARD-25).
fn build_fee_response(tip_seq: u32, base_fee: u64, verified: bool) -> Value {
    let base_fee = base_fee.max(10);
    let base_str = base_fee.to_string();
    json!({
        "status": "success",
        "current_ledger_size": "0",
        "current_queue_size": "0",
        "drops": {
            "base_fee": base_str,
            "median_fee": base_str,
            "minimum_fee": base_str,
            "open_ledger_fee": base_str,
        },
        "expected_ledger_size": "1000",
        "ledger_current_index": tip_seq.saturating_add(1),
        "levels": {
            "median_level": "256",
            "minimum_level": "256",
            "open_ledger_level": "256",
            "reference_level": "256",
        },
        "max_queue_size": "2000",
        "challenger_proof": {
            "verified_locally": verified,
            "source": if verified { "shamap_fee_settings" } else { "default_fallback" },
        }
    })
}

/// Rippled-compatible `fee` command backed by cached SHAMap-verified `FeeSettings`.
pub(crate) async fn handle_fee_value(state: &Arc<ClientState>) -> Value {
    let tip_seq = state
        .verifier
        .read()
        .await
        .latest_quorum_header()
        .map(|h| h.ledger_seq);
    let Some(tip_seq) = tip_seq else {
        return json!({
            "status": "error",
            "error": "noCurrent",
            "error_message": "waiting for first 80% UNL quorum ledger",
        });
    };
    let (base_fee, _reserve_base, _reserve_inc, verified) = get_cached_fee_settings(state).await;
    build_fee_response(tip_seq, base_fee, verified)
}

/// Rippled-compatible `server_state` command (required by `xrpl.js` / Xaman / Crossmark).
pub(crate) async fn handle_server_state_value(state: &Arc<ClientState>) -> Value {
    let peers = state.overlay.peer_count().await;
    let v = state.verifier.read().await;
    let range = validated_ledgers_range(&v);
    let tip = v.latest_quorum_header().cloned();
    let unl_count = v.unl_count();
    let quorum_req = v.quorum_required();
    drop(v);

    let (base_fee, reserve_base, reserve_inc, fee_verified) = if tip.is_some() {
        get_cached_fee_settings(state).await
    } else {
        (
            DEFAULT_BASE_FEE_DROPS,
            DEFAULT_RESERVE_BASE_DROPS,
            DEFAULT_RESERVE_INC_DROPS,
            false,
        )
    };

    let validated_ledger = tip.as_ref().map(|h| {
        json!({
            "base_fee": base_fee,
            "close_time": h.close_time,
            "hash": hex::encode(h.hash).to_uppercase(),
            "reserve_base": reserve_base,
            "reserve_inc": reserve_inc,
            "seq": h.ledger_seq,
        })
    });

    json!({
        "status": "success",
        "state": {
            "build_version": format!("challenger-light-{}", env!("CARGO_PKG_VERSION")),
            "complete_ledgers": range,
            "io_latency_ms": 1,
            "load_base": 256,
            "load_factor": 256,
            "load_factor_fee_escalation": 256,
            "load_factor_fee_queue": 256,
            "load_factor_fee_reference": 256,
            "load_factor_server": 256,
            "network_id": state.config.network.tx_network_id(),
            "peers": peers,
            "server_state": if tip.is_some() { "full" } else { "syncing" },
            "uptime": state.started_at.elapsed().as_secs(),
            "validated_ledger": validated_ledger,
            "validation_quorum": quorum_req,
            "challenger": {
                "trust_model": "zero-trust-local",
                "unl_validators": unl_count,
                "fee_settings_verified": fee_verified,
            }
        }
    })
}

pub(crate) async fn handle_ledger_closed_value(state: &Arc<ClientState>) -> Value {
    let v = state.verifier.read().await;
    let Some(h) = v.latest_quorum_header() else {
        return json!({
            "status": "error",
            "error": "noClosed",
            "error_message": "waiting for first 80% UNL quorum ledger",
        });
    };
    json!({
        "status": "success",
        "ledger_hash": hex::encode(h.hash).to_uppercase(),
        "ledger_index": h.ledger_seq,
        "challenger_proof": {
            "verified_locally": true,
            "quorum_validated": true,
        }
    })
}

pub(crate) async fn handle_ledger_current_value(state: &Arc<ClientState>) -> Value {
    let v = state.verifier.read().await;
    let Some(h) = v.latest_quorum_header() else {
        return json!({
            "status": "error",
            "error": "noCurrent",
            "error_message": "waiting for first 80% UNL quorum ledger",
        });
    };
    json!({
        "status": "success",
        "ledger_current_index": h.ledger_seq.saturating_add(1),
    })
}

/// Maps rippled `account_objects` `type` filter parameter to XRPL `LedgerEntryType` names.
fn matches_object_type_filter(entry_type: &str, filter: Option<&str>) -> bool {
    let Some(f) = filter else {
        return true;
    };
    let expected = match f {
        "check" => "Check",
        "deposit_preauth" => "DepositPreauth",
        "escrow" => "Escrow",
        "nft_offer" => "NFTokenOffer",
        "nft_page" => "NFTokenPage",
        "offer" => "Offer",
        "payment_channel" => "PayChannel",
        "signer_list" => "SignerList",
        "state" => "RippleState",
        "ticket" => "Ticket",
        "amm" => "AMM",
        "did" => "DID",
        "mptoken" => "MPToken",
        "credential" => "Credential",
        other => other,
    };
    entry_type.eq_ignore_ascii_case(expected)
}

fn peer_proof_failure_to_value(err: PeerProofFailure) -> Value {
    match err {
        PeerProofFailure::NoPeers => json!({
            "status": "error",
            "error": "noNetwork",
            "error_message": "no connected XRPL peers available for SHAMap proof",
        }),
        PeerProofFailure::Verification(e) => json!({
            "status": "error",
            "error": "verificationFailed",
            "error_message": e.to_string(),
        }),
        PeerProofFailure::Network(msg) | PeerProofFailure::PeerError(msg) => json!({
            "status": "error",
            "error": "proofUnavailable",
            "error_message": msg,
        }),
    }
}

async fn collect_owner_directory_keys<F, Fut>(
    root_key: Hash256,
    limit: usize,
    mut fetch_page: F,
) -> Result<(Vec<[u8; 32]>, bool), Value>
where
    F: FnMut([u8; 32]) -> Fut,
    Fut: std::future::Future<Output = Result<Option<Value>, Value>>,
{
    let mut page_num: u64 = 0;
    let mut item_keys: Vec<[u8; 32]> = Vec::new();
    let mut seen_pages: HashSet<u64> = HashSet::new();
    let mut truncated = false;

    for page_idx in 0..MAX_DIR_PAGES {
        if !seen_pages.insert(page_num) {
            break;
        }
        let page_key: [u8; 32] = *Keylet::page(root_key, page_num).key.as_bytes();
        let Some(node) = fetch_page(page_key).await? else {
            break;
        };

        let next_page = node
            .get("IndexNext")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| u64::from_str_radix(s, 16).ok()))
            })
            .unwrap_or(0);

        if let Some(indexes) = node.get("Indexes").and_then(Value::as_array) {
            for idx in indexes {
                if item_keys.len() >= limit {
                    truncated = true;
                    break;
                }
                if let Some(hex_str) = idx.as_str() {
                    if let Ok(raw) = hex::decode(hex_str) {
                        if let Ok(arr) = <[u8; 32]>::try_from(raw) {
                            item_keys.push(arr);
                        }
                    }
                }
            }
        }
        if item_keys.len() >= limit {
            if next_page != 0 && !seen_pages.contains(&next_page) {
                truncated = true;
            }
            break;
        }
        if next_page == 0 {
            break;
        }
        if page_idx + 1 == MAX_DIR_PAGES {
            truncated = true;
        }
        page_num = next_page;
    }

    Ok((item_keys, truncated))
}

fn filter_account_objects(
    all_objects: Vec<Value>,
    type_filter: Option<&str>,
    limit: usize,
    mut truncated: bool,
) -> (Vec<Value>, bool) {
    let mut filtered = Vec::new();
    for obj in all_objects {
        let et = obj
            .get("LedgerEntryType")
            .and_then(Value::as_str)
            .unwrap_or("");
        if matches_object_type_filter(et, type_filter) {
            if filtered.len() >= limit {
                truncated = true;
                break;
            }
            filtered.push(obj);
        }
    }
    (filtered, truncated)
}

fn filter_account_lines(
    all_objects: &[Value],
    account_trimmed: &str,
    peer_filter: Option<&str>,
    limit: usize,
    mut truncated: bool,
) -> (Vec<Value>, bool) {
    let mut lines = Vec::new();
    for obj in all_objects {
        if obj.get("LedgerEntryType").and_then(Value::as_str) != Some("RippleState") {
            continue;
        }
        if let Some(line) = ripple_state_to_account_line(obj, account_trimmed) {
            if let Some(peer) = peer_filter {
                if line.get("account").and_then(Value::as_str) != Some(peer) {
                    continue;
                }
            }
            if lines.len() >= limit {
                truncated = true;
                break;
            }
            lines.push(line);
        }
    }
    (lines, truncated)
}

/// Walks an account's SHAMap-verified `OwnerDirectory` pages and returns every referenced
/// ledger object (each individually verified against the quorum-validated `account_hash`).
///
/// Fails closed: if any referenced object fails SHAMap proof verification or decoding,
/// returns an error instead of silently omitting objects.
async fn fetch_verified_owner_objects(
    state: &Arc<ClientState>,
    account: &str,
    param: &Value,
    limit: usize,
) -> Result<(u32, String, String, Vec<Value>, bool), Value> {
    let _walk_permit =
        tokio::time::timeout(Duration::from_secs(2), state.account_objects_sem.acquire())
            .await
            .map_err(|_| {
                json!({
                    "status": "error",
                    "error": "tooBusy",
                    "error_message": "too many concurrent account_objects / account_lines requests",
                })
            })?
            .map_err(|_| {
                json!({
                    "status": "error",
                    "error": "internal",
                    "error_message": "concurrency limiter closed",
                })
            })?;

    let account_id = AccountId::from_base58(account.trim()).map_err(|e| {
        json!({
            "status": "error",
            "error": "actMalformed",
            "error_message": e.to_string(),
        })
    })?;
    let selector = parse_ledger_selector(param).map_err(|_| {
        json!({
            "status": "error",
            "error": "invalidParams",
            "error_message": "invalid ledger_index / ledger_hash selector",
        })
    })?;

    let target_hash = {
        let v = state.verifier.read().await;
        resolve_state_target_ledger(&v, selector, unix_now_secs(), state.config.max_tip_age_secs)
            .map_err(|_| {
                json!({
                    "status": "error",
                    "error": "lgrNotFound",
                    "error_message": "target quorum-validated ledger not available",
                })
            })?
    };

    let (ledger_seq, ledger_hash_hex, account_hash_hex) = {
        let v = state.verifier.read().await;
        match v.header_by_hash(&target_hash) {
            Some(h) => (
                h.ledger_seq,
                hex::encode(h.hash).to_uppercase(),
                hex::encode(h.account_hash).to_uppercase(),
            ),
            None => {
                return Err(json!({
                    "status": "error",
                    "error": "lgrNotFound",
                    "error_message": "quorum ledger header missing",
                }));
            }
        }
    };

    let root_key = Hash256(Keylet::owner_dir(&account_id).key.0);
    let (item_keys, truncated) = collect_owner_directory_keys(root_key, limit, |page_key| {
        let st = Arc::clone(state);
        async move {
            let proof = fetch_verified_proof_from_peers(
                &st,
                target_hash,
                page_key,
                TMLedgerMapType::LmAccountState,
                |v, resp| {
                    v.verify_state_proof_bytes(
                        &target_hash,
                        resp.ledger_header.as_deref(),
                        &page_key,
                        &resp.path,
                    )
                },
            )
            .await
            .map_err(peer_proof_failure_to_value)?;

            let Some(entry) = proof.entry else {
                return Ok(None);
            };
            let node = stobject_to_json(&entry).map_err(|e| {
                json!({
                    "status": "error",
                    "error": "verificationFailed",
                    "error_message": format!("failed to decode verified DirectoryNode: {e}"),
                })
            })?;
            Ok(Some(node))
        }
    })
    .await?;

    // Fetch and SHAMap-verify referenced objects in bounded batches using JoinSet
    // (automatically aborts all child tasks if the caller disconnects).
    let mut verified_objects: Vec<Value> = Vec::with_capacity(item_keys.len());
    for chunk in item_keys.chunks(OBJECT_PROOF_BATCH_SIZE) {
        let mut set: JoinSet<Result<Value, Value>> = JoinSet::new();
        for &obj_key in chunk {
            let st = Arc::clone(state);
            set.spawn(async move {
                let _proof_permit =
                    tokio::time::timeout(Duration::from_secs(3), st.object_proof_sem.acquire())
                        .await
                        .map_err(|_| {
                            json!({
                                "status": "error",
                                "error": "tooBusy",
                                "error_message": "SHAMap proof pipeline busy",
                            })
                        })?
                        .map_err(|_| {
                            json!({
                                "status": "error",
                                "error": "internal",
                                "error_message": "proof limiter closed",
                            })
                        })?;

                let proof = fetch_verified_proof_from_peers(
                    &st,
                    target_hash,
                    obj_key,
                    TMLedgerMapType::LmAccountState,
                    |v, resp| {
                        v.verify_state_proof_bytes(
                            &target_hash,
                            resp.ledger_header.as_deref(),
                            &obj_key,
                            &resp.path,
                        )
                    },
                )
                .await
                .map_err(peer_proof_failure_to_value)?;

                let Some(entry) = proof.entry else {
                    return Err(json!({
                        "status": "error",
                        "error": "verificationFailed",
                        "error_message": format!(
                            "OwnerDirectory referenced object {} proven absent in same ledger",
                            hex::encode(obj_key).to_uppercase()
                        ),
                    }));
                };
                let mut node = stobject_to_json(&entry).map_err(|e| {
                    json!({
                        "status": "error",
                        "error": "verificationFailed",
                        "error_message": format!("failed to decode verified ledger object: {e}"),
                    })
                })?;
                if let Some(map) = node.as_object_mut() {
                    map.insert(
                        "index".to_owned(),
                        json!(hex::encode(obj_key).to_uppercase()),
                    );
                }
                Ok(node)
            });
        }
        while let Some(res) = set.join_next().await {
            match res {
                Ok(Ok(node)) => verified_objects.push(node),
                Ok(Err(err_val)) => {
                    set.abort_all();
                    return Err(err_val);
                }
                Err(_) => {
                    set.abort_all();
                    return Err(json!({
                        "status": "error",
                        "error": "internal",
                        "error_message": "object verification task failed",
                    }));
                }
            }
        }
    }

    Ok((
        ledger_seq,
        ledger_hash_hex,
        account_hash_hex,
        verified_objects,
        truncated,
    ))
}

/// Rippled-compatible `account_objects` backed 100% by SHAMap OwnerDirectory proofs.
pub(crate) async fn handle_account_objects_value(state: &Arc<ClientState>, param: &Value) -> Value {
    let Some(account) = param.get("account").and_then(Value::as_str) else {
        return json!({
            "status": "error",
            "error": "invalidParams",
            "error_message": "missing 'account' parameter",
        });
    };
    let limit = param
        .get("limit")
        .and_then(Value::as_u64)
        .map(|n| (n as usize).clamp(1, MAX_ACCOUNT_OBJECTS_LIMIT))
        .unwrap_or(MAX_ACCOUNT_OBJECTS_LIMIT);
    let type_filter = param.get("type").and_then(Value::as_str);

    let fetch_limit = if type_filter.is_some() {
        MAX_ACCOUNT_OBJECTS_LIMIT
    } else {
        limit
    };
    let (ledger_seq, ledger_hash, account_hash, all_objects, source_truncated) =
        match fetch_verified_owner_objects(state, account, param, fetch_limit).await {
            Ok(res) => res,
            Err(err_val) => return err_val,
        };

    let (filtered, truncated) =
        filter_account_objects(all_objects, type_filter, limit, source_truncated);

    let mut out = json!({
        "status": "success",
        "account": account.trim(),
        "account_objects": filtered,
        "ledger_hash": ledger_hash,
        "ledger_index": ledger_seq,
        "validated": true,
        "challenger_proof": {
            "verified_locally": true,
            "quorum_validated": true,
            "account_hash": account_hash,
        }
    });
    if truncated {
        out["truncated"] = json!(true);
    }
    out
}

/// Rippled-compatible `account_lines` backed 100% by SHAMap OwnerDirectory + RippleState proofs.
pub(crate) async fn handle_account_lines_value(state: &Arc<ClientState>, param: &Value) -> Value {
    let Some(account) = param.get("account").and_then(Value::as_str) else {
        return json!({
            "status": "error",
            "error": "invalidParams",
            "error_message": "missing 'account' parameter",
        });
    };
    let account_trimmed = account.trim();
    let peer_filter = param.get("peer").and_then(Value::as_str).map(str::trim);
    let limit = param
        .get("limit")
        .and_then(Value::as_u64)
        .map(|n| (n as usize).clamp(1, MAX_ACCOUNT_OBJECTS_LIMIT))
        .unwrap_or(MAX_ACCOUNT_OBJECTS_LIMIT);

    let (ledger_seq, ledger_hash, account_hash, all_objects, source_truncated) =
        match fetch_verified_owner_objects(state, account_trimmed, param, MAX_ACCOUNT_OBJECTS_LIMIT)
            .await
        {
            Ok(res) => res,
            Err(err_val) => return err_val,
        };

    let (lines, truncated) = filter_account_lines(
        &all_objects,
        account_trimmed,
        peer_filter,
        limit,
        source_truncated,
    );

    let mut out = json!({
        "status": "success",
        "account": account_trimmed,
        "lines": lines,
        "ledger_hash": ledger_hash,
        "ledger_index": ledger_seq,
        "validated": true,
        "challenger_proof": {
            "verified_locally": true,
            "quorum_validated": true,
            "account_hash": account_hash,
        }
    });
    if truncated {
        out["truncated"] = json!(true);
    }
    out
}

/// Transforms a SHAMap-verified `RippleState` JSON object into a rippled `account_lines` entry
/// from the perspective of `queried_account` (handling low-vs-high balance sign inversion).
pub(crate) fn ripple_state_to_account_line(node: &Value, queried_account: &str) -> Option<Value> {
    let low_limit = node.get("LowLimit")?;
    let high_limit = node.get("HighLimit")?;
    let balance_obj = node.get("Balance")?;

    let low_issuer = low_limit.get("issuer").and_then(Value::as_str)?;
    let high_issuer = high_limit.get("issuer").and_then(Value::as_str)?;
    let currency = balance_obj
        .get("currency")
        .or_else(|| low_limit.get("currency"))
        .and_then(Value::as_str)?;
    let raw_balance = balance_obj.get("value").and_then(Value::as_str)?;
    let flags = node.get("Flags").and_then(Value::as_u64).unwrap_or(0) as u32;

    let is_low = low_issuer == queried_account;
    let is_high = high_issuer == queried_account;
    if !is_low && !is_high {
        return None;
    }

    let (
        peer,
        limit,
        limit_peer,
        balance,
        quality_in,
        quality_out,
        no_ripple,
        no_ripple_peer,
        freeze,
        freeze_peer,
        deep_freeze,
        deep_freeze_peer,
        authorized,
        peer_authorized,
    ) = if is_low {
        (
            high_issuer,
            low_limit
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("0"),
            high_limit
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("0"),
            raw_balance.to_owned(),
            node.get("LowQualityIn")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            node.get("LowQualityOut")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            (flags & LSF_LOW_NO_RIPPLE) != 0,
            (flags & LSF_HIGH_NO_RIPPLE) != 0,
            (flags & LSF_LOW_FREEZE) != 0,
            (flags & LSF_HIGH_FREEZE) != 0,
            (flags & LSF_LOW_DEEP_FREEZE) != 0,
            (flags & LSF_HIGH_DEEP_FREEZE) != 0,
            (flags & LSF_LOW_AUTH) != 0,
            (flags & LSF_HIGH_AUTH) != 0,
        )
    } else {
        (
            low_issuer,
            high_limit
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("0"),
            low_limit
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("0"),
            negate_decimal_string(raw_balance),
            node.get("HighQualityIn")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            node.get("HighQualityOut")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            (flags & LSF_HIGH_NO_RIPPLE) != 0,
            (flags & LSF_LOW_NO_RIPPLE) != 0,
            (flags & LSF_HIGH_FREEZE) != 0,
            (flags & LSF_LOW_FREEZE) != 0,
            (flags & LSF_HIGH_DEEP_FREEZE) != 0,
            (flags & LSF_LOW_DEEP_FREEZE) != 0,
            (flags & LSF_HIGH_AUTH) != 0,
            (flags & LSF_LOW_AUTH) != 0,
        )
    };

    let mut line = json!({
        "account": peer,
        "balance": balance,
        "currency": currency,
        "limit": limit,
        "limit_peer": limit_peer,
        "quality_in": quality_in,
        "quality_out": quality_out,
    });
    let obj = line.as_object_mut()?;
    if no_ripple {
        obj.insert("no_ripple".to_owned(), json!(true));
    }
    if no_ripple_peer {
        obj.insert("no_ripple_peer".to_owned(), json!(true));
    }
    if freeze {
        obj.insert("freeze".to_owned(), json!(true));
    }
    if freeze_peer {
        obj.insert("freeze_peer".to_owned(), json!(true));
    }
    if deep_freeze {
        obj.insert("deep_freeze".to_owned(), json!(true));
    }
    if deep_freeze_peer {
        obj.insert("deep_freeze_peer".to_owned(), json!(true));
    }
    if authorized {
        obj.insert("authorized".to_owned(), json!(true));
    }
    if peer_authorized {
        obj.insert("peer_authorized".to_owned(), json!(true));
    }
    let _ = (LSF_LOW_RESERVE, LSF_HIGH_RESERVE);
    Some(line)
}

fn negate_decimal_string(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed == "0" || trimmed == "-0" || trimmed == "0.0" {
        return "0".to_owned();
    }
    if let Some(pos) = trimmed.strip_prefix('-') {
        pos.to_owned()
    } else {
        format!("-{trimmed}")
    }
}

/// Helper to create the default global semaphores for `ClientState`.
pub(crate) fn new_wallet_semaphores() -> (Semaphore, Semaphore) {
    (
        Semaphore::new(MAX_ACCOUNT_OBJECTS_INFLIGHT),
        Semaphore::new(MAX_OBJECT_PROOFS_INFLIGHT),
    )
}

/// Spawns the rippled-compatible wallet WebSocket server on `listen_addr`.
pub(crate) async fn spawn_wallet_ws_server(
    client: Arc<ClientState>,
    listen_addr: SocketAddr,
    allow_any_origin: bool,
) -> Result<(), String> {
    let listener = tokio::net::TcpListener::bind(listen_addr)
        .await
        .map_err(|e| format!("failed to bind --wallet-ws on {listen_addr}: {e}"))?;
    let router = build_wallet_ws_router(client, listen_addr, allow_any_origin);
    info!(
        wallet_ws = %format!("ws://{listen_addr}"),
        allow_any_origin,
        "rippled-compatible wallet WebSocket server ready"
    );
    tokio::spawn(async move {
        if let Err(e) = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        {
            warn!(error = %e, "wallet WebSocket server exited");
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn wallet_ws_header_guard_enforces_loopback_and_blocks_smuggling() {
        let listen: SocketAddr = "127.0.0.1:6006".parse().unwrap();

        // Missing Host -> rejected
        let empty = HeaderMap::new();
        assert!(validate_wallet_ws_headers(&empty, listen, false, false).is_err());

        // Native wallet (no Origin, loopback Host) -> allowed
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("127.0.0.1:6006"));
        assert!(validate_wallet_ws_headers(&h, listen, false, false).is_ok());

        // Userinfo / bracket smuggling in Host -> rejected even with allow_any_origin
        let mut smuggle = HeaderMap::new();
        smuggle.insert(
            header::HOST,
            HeaderValue::from_static("localhost:80@evil.com"),
        );
        assert!(validate_wallet_ws_headers(&smuggle, listen, false, false).is_err());
        assert!(validate_wallet_ws_headers(&smuggle, listen, true, false).is_err());

        let mut bracket_smuggle = HeaderMap::new();
        bracket_smuggle.insert(header::HOST, HeaderValue::from_static("[::1]evil.com"));
        assert!(validate_wallet_ws_headers(&bracket_smuggle, listen, false, false).is_err());

        // Duplicate Host -> rejected
        let mut dup_host = HeaderMap::new();
        dup_host.append(header::HOST, HeaderValue::from_static("127.0.0.1:6006"));
        dup_host.append(header::HOST, HeaderValue::from_static("127.0.0.1:6006"));
        assert!(validate_wallet_ws_headers(&dup_host, listen, false, false).is_err());

        // Browser wallet extension origin -> allowed
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("chrome-extension://abcdef1234567890"),
        );
        assert!(validate_wallet_ws_headers(&h, listen, false, false).is_ok());

        // Localhost web app -> allowed
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://localhost:5173"),
        );
        assert!(validate_wallet_ws_headers(&h, listen, false, false).is_ok());

        // Userinfo smuggling in Origin -> rejected
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://localhost:80@evil.com"),
        );
        assert!(validate_wallet_ws_headers(&h, listen, false, false).is_err());

        // Origin: null -> rejected even with allow_any_origin
        h.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(validate_wallet_ws_headers(&h, listen, false, false).is_err());
        assert!(validate_wallet_ws_headers(&h, listen, true, false).is_err());

        // Untrusted web origin -> rejected unless allow_any_origin
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert!(validate_wallet_ws_headers(&h, listen, false, false).is_err());
        assert!(validate_wallet_ws_headers(&h, listen, true, false).is_ok());

        // HTTP POST requires Content-Type: application/json
        let mut post_h = HeaderMap::new();
        post_h.insert(header::HOST, HeaderValue::from_static("127.0.0.1:6006"));
        assert!(validate_wallet_ws_headers(&post_h, listen, false, true).is_err());
        post_h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert!(validate_wallet_ws_headers(&post_h, listen, false, true).is_err());
        post_h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        assert!(validate_wallet_ws_headers(&post_h, listen, false, true).is_ok());
    }

    #[test]
    fn ripple_state_converts_both_low_and_high_account_perspectives() {
        let low = "rLowAccount11111111111111111111111";
        let high = "rHighAccount2222222222222222222222";
        let node = json!({
            "LedgerEntryType": "RippleState",
            "Flags": LSF_LOW_NO_RIPPLE | LSF_HIGH_FREEZE,
            "Balance": { "currency": "USD", "issuer": "rrrrrrrrrrrrrrrrrrrrBZbvji", "value": "42.5" },
            "LowLimit": { "currency": "USD", "issuer": low, "value": "1000" },
            "HighLimit": { "currency": "USD", "issuer": high, "value": "500" },
            "LowQualityIn": 100,
            "HighQualityOut": 200
        });

        let low_line = ripple_state_to_account_line(&node, low).unwrap();
        assert_eq!(low_line["account"], high);
        assert_eq!(low_line["balance"], "42.5");
        assert_eq!(low_line["currency"], "USD");
        assert_eq!(low_line["limit"], "1000");
        assert_eq!(low_line["limit_peer"], "500");
        assert_eq!(low_line["no_ripple"], true);
        assert_eq!(low_line["freeze_peer"], true);
        assert!(low_line.get("freeze").is_none());

        let high_line = ripple_state_to_account_line(&node, high).unwrap();
        assert_eq!(high_line["account"], low);
        assert_eq!(high_line["balance"], "-42.5");
        assert_eq!(high_line["limit"], "500");
        assert_eq!(high_line["limit_peer"], "1000");
        assert_eq!(high_line["no_ripple_peer"], true);
        assert_eq!(high_line["freeze"], true);
        assert_eq!(high_line["quality_out"], 200);

        assert!(ripple_state_to_account_line(&node, "rUnrelated").is_none());
        assert_eq!(negate_decimal_string("0"), "0");
        assert_eq!(negate_decimal_string("-12.34"), "12.34");
    }

    #[test]
    fn ws_envelope_and_ledger_closed_event_match_rippled_schema() {
        let ok_frame = wrap_ws_response(Some(json!(7)), json!({ "status": "success" }));
        assert_eq!(ok_frame["id"], 7);
        assert_eq!(ok_frame["status"], "success");
        assert_eq!(ok_frame["type"], "response");
        assert!(ok_frame["result"].is_object());
        assert!(ok_frame["result"].get("status").is_none());

        let err_frame = wrap_ws_response(
            Some(json!("req-2")),
            json!({ "status": "error", "error": "actNotFound", "error_message": "not found", "exists": false }),
        );
        assert_eq!(err_frame["id"], "req-2");
        assert_eq!(err_frame["status"], "error");
        assert_eq!(err_frame["error"], "actNotFound");
        assert_eq!(err_frame["exists"], false);

        let ev = LedgerClosedEvent {
            ledger_seq: 95_000_000,
            ledger_hash: "AA".repeat(32),
            close_time: 818_000_000,
            validated_ledgers: "94999900-95000000".to_owned(),
            fee_base: 10,
            reserve_base: 1_000_000,
            reserve_inc: 200_000,
        };
        let ev_json = ev.to_rippled_json();
        assert_eq!(ev_json["type"], "ledgerClosed");
        assert_eq!(ev_json["ledger_index"], 95_000_000);
        assert_eq!(ev_json["challenger_proof"]["verified_locally"], true);
    }

    #[test]
    fn parse_args_supports_wallet_ws_flags() {
        let cfg1 = crate::parse_args_from(["--wallet-ws"]).unwrap();
        assert_eq!(cfg1.wallet_ws, Some("127.0.0.1:6006".parse().unwrap()));
        assert!(!cfg1.wallet_ws_allow_any_origin);

        let cfg2 = crate::parse_args_from([
            "--wallet-ws",
            "127.0.0.1:7070",
            "--wallet-ws-allow-any-origin",
        ])
        .unwrap();
        assert_eq!(cfg2.wallet_ws, Some("127.0.0.1:7070".parse().unwrap()));
        assert!(cfg2.wallet_ws_allow_any_origin);

        let cfg3 = crate::parse_args_from(["--wallet-ws", "--no-tui"]).unwrap();
        assert_eq!(cfg3.wallet_ws, Some("127.0.0.1:6006".parse().unwrap()));
        assert_eq!(cfg3.tui, Some(false));
    }

    #[test]
    fn fee_response_matches_base_fee_without_markup() {
        let resp = build_fee_response(109_000_000, 10, true);
        assert_eq!(resp["status"], "success");
        assert_eq!(resp["drops"]["base_fee"], "10");
        assert_eq!(resp["drops"]["minimum_fee"], "10");
        assert_eq!(resp["drops"]["open_ledger_fee"], "10");
        assert_eq!(resp["drops"]["median_fee"], "10");
        assert_eq!(resp["levels"]["reference_level"], "256");
        assert_eq!(resp["levels"]["open_ledger_level"], "256");
        assert_eq!(resp["levels"]["median_level"], "256");
        assert_eq!(resp["challenger_proof"]["verified_locally"], true);
    }

    #[tokio::test]
    async fn owner_directory_truncation_and_post_filter_limits() {
        let root_key = Hash256([0x11; 32]);
        let page0_key = *Keylet::page(root_key, 0).key.as_bytes();
        let page1_key = *Keylet::page(root_key, 1).key.as_bytes();

        let offer_keys: Vec<[u8; 32]> = (0..32u8).map(|i| [i + 1; 32]).collect();
        let trustline_key = [0xAA; 32];

        let page0_node = json!({
            "LedgerEntryType": "DirectoryNode",
            "Indexes": offer_keys.iter().map(|k| hex::encode(k).to_uppercase()).collect::<Vec<_>>(),
            "IndexNext": "1",
        });
        let page1_node = json!({
            "LedgerEntryType": "DirectoryNode",
            "Indexes": [hex::encode(trustline_key).to_uppercase()],
            "IndexNext": "0",
        });

        let fetch_two_pages = |key: [u8; 32]| {
            let p0 = page0_node.clone();
            let p1 = page1_node.clone();
            async move {
                if key == page0_key {
                    Ok(Some(p0))
                } else if key == page1_key {
                    Ok(Some(p1))
                } else {
                    Ok(None)
                }
            }
        };

        // 1. Exact page-boundary limit (32) with IndexNext != 0 must report truncated = true.
        let (keys_32, trunc_32) = collect_owner_directory_keys(root_key, 32, fetch_two_pages)
            .await
            .unwrap();
        assert_eq!(keys_32.len(), 32);
        assert!(
            trunc_32,
            "page-boundary limit with IndexNext=1 must set truncated=true"
        );

        // 2. Single-page directory with 32 entries and IndexNext == 0 is NOT truncated at limit 32.
        let page0_only = json!({
            "LedgerEntryType": "DirectoryNode",
            "Indexes": offer_keys.iter().map(|k| hex::encode(k).to_uppercase()).collect::<Vec<_>>(),
            "IndexNext": "0",
        });
        let (keys_exact, trunc_exact) = collect_owner_directory_keys(root_key, 32, |key| {
            let p0 = page0_only.clone();
            async move { Ok((key == page0_key).then_some(p0)) }
        })
        .await
        .unwrap();
        assert_eq!(keys_exact.len(), 32);
        assert!(!trunc_exact);

        // 3. Filtered account_lines & type-filtered account_objects scan past page 0 (up to
        // MAX_ACCOUNT_OBJECTS_LIMIT) and return the page-1 RippleState even when caller limit is 32.
        let (all_keys, all_trunc) =
            collect_owner_directory_keys(root_key, MAX_ACCOUNT_OBJECTS_LIMIT, fetch_two_pages)
                .await
                .unwrap();
        assert_eq!(all_keys.len(), 33);
        assert!(!all_trunc);

        let low = "rLowAccount11111111111111111111111";
        let high = "rHighAccount2222222222222222222222";
        let mut all_objects: Vec<Value> = (0..32)
            .map(|i| json!({ "LedgerEntryType": "Offer", "Sequence": i }))
            .collect();
        all_objects.push(json!({
            "LedgerEntryType": "RippleState",
            "Flags": 0,
            "Balance": { "currency": "USD", "issuer": "rrrrrrrrrrrrrrrrrrrrBZbvji", "value": "10" },
            "LowLimit": { "currency": "USD", "issuer": low, "value": "100" },
            "HighLimit": { "currency": "USD", "issuer": high, "value": "0" },
        }));

        let (lines, lines_trunc) = filter_account_lines(&all_objects, low, None, 32, all_trunc);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["account"], high);
        assert_eq!(lines[0]["balance"], "10");
        assert!(!lines_trunc);

        let (state_objs, state_trunc) =
            filter_account_objects(all_objects, Some("state"), 32, all_trunc);
        assert_eq!(state_objs.len(), 1);
        assert_eq!(state_objs[0]["LedgerEntryType"], "RippleState");
        assert!(!state_trunc);
    }

    #[test]
    fn wallet_ws_rate_limiter_rejects_bursts_and_bounds_ip_map() {
        let limiter = WalletRateLimiter::new(4);
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let t0 = Instant::now();

        // Expensive `submit` costs 2 tokens out of 10 capacity => 5 allowed, 6th rejected.
        for i in 0..5 {
            assert!(
                limiter.check(ip, "submit", t0),
                "submit #{i} within burst should be allowed"
            );
        }
        assert!(
            !limiter.check(ip, "submit", t0),
            "6th immediate submit must be rate-limited"
        );

        // After 1 second (refill 2.0/sec), one more submit is allowed.
        let t1 = t0 + Duration::from_secs(1);
        assert!(limiter.check(ip, "submit", t1));
        assert!(!limiter.check(ip, "submit", t1));

        // Expensive `tx_set` costs 5 tokens out of 10 capacity => 2 allowed, 3rd rejected.
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        assert!(limiter.check(ip2, "tx_set", t0));
        assert!(limiter.check(ip2, "tx_set", t0));
        assert!(!limiter.check(ip2, "tx_set", t0));

        // Bounded IP map capacity: inserting 20 distinct IPs never exceeds max_ips (4).
        for octet in 10u8..30u8 {
            let distinct = IpAddr::V4(Ipv4Addr::new(192, 168, 1, octet));
            let _ = limiter.check(
                distinct,
                "ping",
                t0 + Duration::from_millis(u64::from(octet)),
            );
            assert!(limiter.tracked_ip_count() <= 4);
        }
        assert_eq!(limiter.tracked_ip_count(), 4);
    }

    #[test]
    fn client_ip_trusts_forwarded_headers_only_from_loopback_and_buckets_ipv6_by_64() {
        let loopback_v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let loopback_v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let public_peer: IpAddr = "203.0.113.50".parse().unwrap();

        // 1. CF-Connecting-IP is ignored without explicit opt-in (even from loopback proxies).
        let mut cf_headers = HeaderMap::new();
        cf_headers.insert("cf-connecting-ip", "198.51.100.7".parse().unwrap());
        assert_eq!(
            extract_client_ip(&cf_headers, loopback_v4),
            loopback_v4,
            "CF-Connecting-IP must not be trusted without explicit opt-in"
        );
        assert_eq!(
            extract_client_ip(&cf_headers, loopback_v6),
            loopback_v6,
            "CF-Connecting-IP must not be trusted without explicit opt-in"
        );
        assert_eq!(
            extract_client_ip(&cf_headers, public_peer),
            public_peer,
            "CF-Connecting-IP must be ignored for non-loopback peers"
        );

        // 2. X-Forwarded-For uses rightmost non-loopback entry from loopback, ignored otherwise.
        let mut xff_headers = HeaderMap::new();
        xff_headers.insert(
            "x-forwarded-for",
            "1.2.3.4, 198.51.100.99, 127.0.0.1".parse().unwrap(),
        );
        assert_eq!(
            extract_client_ip(&xff_headers, loopback_v4),
            "198.51.100.99".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            extract_client_ip(&xff_headers, public_peer),
            public_peer,
            "X-Forwarded-For must be ignored for non-loopback peers"
        );

        // 3. Two IPv6 addresses in the same /64 share one rate-limit bucket.
        let v6_a: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:abcd:1234:dead:beef:cafe:9999".parse().unwrap();
        let v6_other: IpAddr = "2001:db8:abcd:5678::1".parse().unwrap();
        let expected_bucket: IpAddr = "2001:db8:abcd:1234::".parse().unwrap();

        assert_eq!(extract_client_ip(&HeaderMap::new(), v6_a), expected_bucket);
        assert_eq!(extract_client_ip(&HeaderMap::new(), v6_b), expected_bucket);
        assert_ne!(
            extract_client_ip(&HeaderMap::new(), v6_other),
            expected_bucket
        );

        // Exhaust expensive tx_set bucket (cost 5, capacity 10 => 2 calls) using v6_a and v6_b:
        // the 3rd call from v6_b must be rate-limited because both share one /64 bucket.
        let limiter = WalletRateLimiter::new(16);
        let t0 = Instant::now();
        assert!(limiter.check(v6_a, "tx_set", t0));
        assert!(limiter.check(v6_b, "tx_set", t0));
        assert!(
            !limiter.check(v6_b, "tx_set", t0),
            "second IPv6 address in same /64 must share the same rate-limit bucket"
        );
        assert_eq!(limiter.tracked_ip_count(), 1);
        // A different /64 gets its own bucket.
        assert!(limiter.check(v6_other, "tx_set", t0));
        assert_eq!(limiter.tracked_ip_count(), 2);
    }
}
