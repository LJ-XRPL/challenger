//! Zero-dependency Tokio HTTP/1.1 JSON-RPC, Telemetry, Prometheus Metrics, and Web Dashboard server (`[port_rpc_admin_local]`).

pub(crate) mod handlers;
pub(crate) mod history;
pub(crate) mod niche;
pub(crate) mod pathfind;
pub(crate) mod simulate;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use tracing::warn;

use crate::dashboard::{DASHBOARD_HERO_JPG, DASHBOARD_HTML, DASHBOARD_ICON_PNG};
use crate::error::{RpcError, ValidatorError};
use crate::handle::CachedTelemetry;
use crate::node::ValidatorHandle;
use crate::telemetry::render_prometheus_metrics;

const MAX_RPC_HEADER_BYTES: usize = 64 * 1024;
const MAX_RPC_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_PUBLIC_RPC_BODY_BYTES: usize = 256 * 1024;
const MAX_PUBLIC_JSON_DEPTH: usize = 16;
const MAX_PUBLIC_JSON_TOKENS: usize = 2_048;
const MAX_PUBLIC_JSON_PARSE_CONCURRENCY: usize = 64;
const MAX_RPC_PUBLIC_CONNECTIONS: usize = 448;
const MAX_RPC_ADMIN_CONNECTIONS: usize = 64;
const MAX_RPC_CONNECTIONS_PER_IP: usize = 32;
const MAX_PUBLIC_STREAM_CONNECTIONS: usize = 32;
const MAX_ADMIN_STREAM_CONNECTIONS: usize = 16;
const MAX_PUBLIC_STREAMS_PER_IP: usize = 4;
const RPC_KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const RPC_MAX_REQUESTS_PER_CONN: usize = 10_000;
const RPC_READ_TIMEOUT: Duration = Duration::from_secs(5);
const RPC_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const WS_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DASHBOARD_CSP: &str =
    "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self';";

/// Shared lock-free counters for HTTP/RPC connection, keep-alive, queue, and overload telemetry.
#[derive(Debug, Default)]
pub(crate) struct RpcRuntimeMetrics {
    pub http_connections_accepted_total: AtomicU64,
    pub http_connections_active: AtomicU64,
    pub http_connections_rejected_total: AtomicU64,
    pub http_keepalive_requests_total: AtomicU64,
    pub rpc_requests_total: AtomicU64,
    pub rpc_requests_rejected_overload_total: AtomicU64,
    pub rpc_inflight_reads: AtomicU64,
    pub rpc_inflight_writes: AtomicU64,
    pub rpc_queue_wait_us_max: AtomicU64,
    pub overlay_bulk_dropped_total: AtomicU64,
}

impl RpcRuntimeMetrics {
    pub(crate) fn record_queue_wait_us(&self, wait_us: u64) {
        self.rpc_queue_wait_us_max
            .fetch_max(wait_us, Ordering::Relaxed);
    }
}

struct IpConnectionTracker {
    max_per_ip: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

struct IpConnectionPermit {
    tracker: Arc<IpConnectionTracker>,
    ip: IpAddr,
}

fn normalize_tracker_ip(ip: IpAddr) -> IpAddr {
    let canonical = ip.to_canonical();
    match canonical {
        IpAddr::V6(v6) if !v6.is_loopback() => {
            let masked = u128::from(v6) & !((1u128 << 64) - 1);
            IpAddr::V6(std::net::Ipv6Addr::from(masked))
        }
        other => other,
    }
}

impl IpConnectionTracker {
    fn new(max_per_ip: usize) -> Self {
        Self {
            max_per_ip,
            counts: Mutex::new(HashMap::new()),
        }
    }

    fn try_acquire(
        self: &Arc<Self>,
        ip: IpAddr,
        is_admin: bool,
        global_cap: usize,
    ) -> Option<IpConnectionPermit> {
        let key = normalize_tracker_ip(ip);
        // Loopback and configured RPC admin peers (e.g. Docker bridge or local proxy)
        // share one source IP; enforce the pool cap on them while strictly capping
        // each public remote IP (or IPv6 /64 prefix).
        let limit = if key.is_loopback() || is_admin {
            global_cap
        } else {
            self.max_per_ip
        };
        let mut guard = self.counts.lock().ok()?;
        let entry = guard.entry(key).or_insert(0);
        if *entry >= limit {
            return None;
        }
        *entry += 1;
        Some(IpConnectionPermit {
            tracker: Arc::clone(self),
            ip: key,
        })
    }

    fn try_acquire_strict(self: &Arc<Self>, ip: IpAddr) -> Option<IpConnectionPermit> {
        let key = normalize_tracker_ip(ip);
        let mut guard = self.counts.lock().ok()?;
        let entry = guard.entry(key).or_insert(0);
        if *entry >= self.max_per_ip {
            return None;
        }
        *entry += 1;
        Some(IpConnectionPermit {
            tracker: Arc::clone(self),
            ip: key,
        })
    }
}

struct StreamLimits {
    public_streams: Arc<Semaphore>,
    admin_streams: Arc<Semaphore>,
    per_ip_public_streams: Arc<IpConnectionTracker>,
}

struct StreamPermit {
    _pool: tokio::sync::OwnedSemaphorePermit,
    _per_ip: Option<IpConnectionPermit>,
}

impl StreamLimits {
    fn new(max_public: usize, max_admin: usize, max_public_per_ip: usize) -> Self {
        Self {
            public_streams: Arc::new(Semaphore::new(max_public)),
            admin_streams: Arc::new(Semaphore::new(max_admin)),
            per_ip_public_streams: Arc::new(IpConnectionTracker::new(max_public_per_ip)),
        }
    }

    fn try_acquire(&self, peer_ip: IpAddr, is_admin: bool) -> Option<StreamPermit> {
        if is_admin {
            let pool = Arc::clone(&self.admin_streams).try_acquire_owned().ok()?;
            Some(StreamPermit {
                _pool: pool,
                _per_ip: None,
            })
        } else {
            let per_ip = self.per_ip_public_streams.try_acquire_strict(peer_ip)?;
            let pool = Arc::clone(&self.public_streams).try_acquire_owned().ok()?;
            Some(StreamPermit {
                _pool: pool,
                _per_ip: Some(per_ip),
            })
        }
    }
}

impl Drop for IpConnectionPermit {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.tracker.counts.lock() {
            if let Some(count) = guard.get_mut(&self.ip) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    guard.remove(&self.ip);
                }
            }
        }
    }
}

struct ActiveConnGuard {
    metrics: Arc<RpcRuntimeMetrics>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.metrics
            .http_connections_active
            .fetch_sub(1, Ordering::Relaxed);
    }
}

// Parse once at bind time. A bare address is a single host, including 0.0.0.0.
fn parse_admin_network(entry: &str) -> Result<(IpAddr, u8), ValidatorError> {
    let invalid = || ValidatorError::Config(format!("invalid RPC admin address or CIDR `{entry}`"));
    let (host, prefix) = entry
        .split_once('/')
        .map_or((entry, None), |(host, prefix)| (host, Some(prefix)));
    let raw_ip: IpAddr = host.parse().map_err(|_| invalid())?;
    let raw_bits = if raw_ip.is_ipv4() { 32 } else { 128 };
    let raw_prefix = match prefix {
        Some(prefix) => prefix
            .parse::<u8>()
            .ok()
            .filter(|n| *n <= raw_bits)
            .ok_or_else(invalid)?,
        None => raw_bits,
    };
    let ip = raw_ip.to_canonical();
    let prefix = if raw_ip.is_ipv6() && ip.is_ipv4() {
        raw_prefix.saturating_sub(96)
    } else {
        raw_prefix
    };
    Ok((ip, prefix))
}

fn requires_admin(method: &str, params: &Value) -> bool {
    if matches!(
        method,
        "submit"
            | "submit_batch"
            | "submit_multisigned"
            | "sign"
            | "sign_for"
            | "wallet_propose"
            | "feature"
            | "consensus_info"
            | "channel_authorize"
    ) {
        return true;
    }
    if method == "ledger" {
        let truthy = |key: &str| {
            params
                .get(key)
                .is_some_and(|v| v.as_bool().unwrap_or(false) || v.as_u64().is_some_and(|n| n != 0))
        };
        return truthy("accounts") || truthy("full");
    }
    false
}

fn is_rpc_admin(peer: IpAddr, admin: &[(IpAddr, u8)]) -> bool {
    admin
        .iter()
        .any(|&(network, prefix)| match (network, peer.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                prefix == 0 || (u32::from(net) ^ u32::from(ip)) >> (32 - prefix) == 0
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                prefix == 0 || (u128::from(net) ^ u128::from(ip)) >> (128 - prefix) == 0
            }
            _ => false,
        })
}

fn is_valid_port(p: &str) -> bool {
    !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit())
}

fn strip_host_port(raw: &str) -> Option<&str> {
    let s = raw.trim();
    if s.is_empty()
        || s.bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let after = &rest[end + 1..];
        if !after.is_empty() {
            let port = after.strip_prefix(':')?;
            if !is_valid_port(port) {
                return None;
            }
        }
        return Some(&s[..=end + 1]);
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => {
            if is_valid_port(p) && !h.is_empty() {
                Some(h)
            } else {
                None
            }
        }
        _ => Some(s),
    }
}

fn is_local_or_bound_host(raw_host: &str, bound_ip: IpAddr) -> bool {
    let Some(host) = strip_host_port(raw_host) else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host.eq_ignore_ascii_case("[::1]")
        || host.eq_ignore_ascii_case("::1")
    {
        return true;
    }
    if let Ok(extra) = std::env::var("CHALLENGER_RPC_ALLOWED_HOSTS") {
        if extra
            .split(',')
            .any(|h| h.trim().eq_ignore_ascii_case(host))
        {
            return true;
        }
    }
    if !bound_ip.is_unspecified() {
        let unbracketed = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            if ip.to_canonical() == bound_ip.to_canonical() {
                return true;
            }
        }
    }
    false
}

fn is_local_origin(raw_origin: &str) -> bool {
    let trimmed = raw_origin.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("null")
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'@' | b'\\'))
    {
        return false;
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    if rest.contains('/') {
        return false;
    }
    let Some(host) = strip_host_port(rest) else {
        return false;
    };
    host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host.eq_ignore_ascii_case("[::1]")
        || host.eq_ignore_ascii_case("::1")
}

/// Binds the HTTP JSON-RPC listener with the selected port's admin allowlist.
pub async fn spawn_rpc_server(
    bind_addr: SocketAddr,
    admin: &[String],
    handle: ValidatorHandle,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>), ValidatorError> {
    let admin = admin
        .iter()
        .map(|entry| parse_admin_network(entry))
        .collect::<Result<Vec<_>, _>>()?;
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let public_connections = Arc::new(Semaphore::new(MAX_RPC_PUBLIC_CONNECTIONS));
    let admin_connections = Arc::new(Semaphore::new(MAX_RPC_ADMIN_CONNECTIONS));
    let public_parse_sem = Arc::new(Semaphore::new(MAX_PUBLIC_JSON_PARSE_CONCURRENCY));
    let streams = Arc::new(StreamLimits::new(
        MAX_PUBLIC_STREAM_CONNECTIONS,
        MAX_ADMIN_STREAM_CONNECTIONS,
        MAX_PUBLIC_STREAMS_PER_IP,
    ));
    let per_ip = Arc::new(IpConnectionTracker::new(MAX_RPC_CONNECTIONS_PER_IP));
    let telemetry_cache = Arc::new(TelemetryHttpCache::new(TELEMETRY_HTTP_CACHE_TTL));

    let task = tokio::spawn(async move {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            let metrics = handle.rpc_metrics();
                            let is_admin = is_rpc_admin(peer.ip(), &admin);
                            let (conn_sem, pool_cap) = if is_admin {
                                (&admin_connections, MAX_RPC_ADMIN_CONNECTIONS)
                            } else {
                                (&public_connections, MAX_RPC_PUBLIC_CONNECTIONS)
                            };
                            let Ok(permit) = Arc::clone(conn_sem).try_acquire_owned() else {
                                metrics
                                    .http_connections_rejected_total
                                    .fetch_add(1, Ordering::Relaxed);
                                continue;
                            };
                            let Some(ip_permit) = per_ip.try_acquire(peer.ip(), is_admin, pool_cap) else {
                                metrics
                                    .http_connections_rejected_total
                                    .fetch_add(1, Ordering::Relaxed);
                                continue;
                            };
                            let _ = stream.set_nodelay(true);
                            metrics
                                .http_connections_accepted_total
                                .fetch_add(1, Ordering::Relaxed);
                            metrics
                                .http_connections_active
                                .fetch_add(1, Ordering::Relaxed);
                            let active_guard = ActiveConnGuard { metrics };
                            let h = handle.clone();
                            let s = Arc::clone(&streams);
                            let tc = Arc::clone(&telemetry_cache);
                            let pps = Arc::clone(&public_parse_sem);
                            let mut conn_shutdown = shutdown_rx.clone();
                            let peer_ip = peer.ip();
                            let bound_ip = local_addr.ip();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let _ip_permit = ip_permit;
                                let _active_guard = active_guard;
                                tokio::select! {
                                    biased;
                                    _ = conn_shutdown.changed() => {}
                                    () = handle_http_connection(stream, h, is_admin, peer_ip, bound_ip, s, tc, pps) => {}
                                }
                            });
                        }
                        Err(e) => {
                            warn!(error = %e, "RPC accept error");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    }
                }
            }
        }
    });

    Ok((local_addr, task))
}

const TELEMETRY_HTTP_CACHE_TTL: Duration = Duration::from_millis(500);
const TELEMETRY_HTTP_CACHE_ERR_TTL: Duration = Duration::from_millis(250);

struct TelemetryHttpCacheState {
    entry: Option<(Instant, Arc<CachedTelemetry>)>,
    last_err: Option<(Instant, RpcError)>,
}

/// Lightweight HTTP-layer 500ms TTL cache for `/api/telemetry`, `/metrics`,
/// and `/api/events` fallback snapshots. Protects the validator event loop from
/// burst scraping when the background watch snapshot is not yet populated.
struct TelemetryHttpCache {
    ttl: Duration,
    err_ttl: Duration,
    state: std::sync::Mutex<TelemetryHttpCacheState>,
    refresh_lock: tokio::sync::Mutex<()>,
}

impl TelemetryHttpCache {
    fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            err_ttl: TELEMETRY_HTTP_CACHE_ERR_TTL,
            state: std::sync::Mutex::new(TelemetryHttpCacheState {
                entry: None,
                last_err: None,
            }),
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    fn get_fresh(&self, now: Instant) -> Option<Arc<CachedTelemetry>> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .entry
            .as_ref()
            .filter(|(ts, _)| now.saturating_duration_since(*ts) < self.ttl)
            .map(|(_, body)| Arc::clone(body))
    }

    fn get_recent_err(&self, now: Instant) -> Option<RpcError> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .last_err
            .as_ref()
            .filter(|(ts, _)| now.saturating_duration_since(*ts) < self.err_ttl)
            .map(|(_, err)| err.clone())
    }

    fn store(&self, now: Instant, body: Arc<CachedTelemetry>) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.entry = Some((now, body));
        guard.last_err = None;
    }

    fn store_err(&self, now: Instant, err: RpcError) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.last_err = Some((now, err));
    }

    async fn lock_refresh(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.refresh_lock.lock().await
    }

    async fn get_or_refresh(
        &self,
        handle: &ValidatorHandle,
    ) -> Result<Arc<CachedTelemetry>, RpcError> {
        if let Some(cached) = handle.cached_telemetry() {
            return Ok(cached);
        }
        let now = Instant::now();
        if let Some(cached) = self.get_fresh(now) {
            return Ok(cached);
        }
        if let Some(err) = self.get_recent_err(now) {
            return Err(err);
        }
        let _refresh_guard = self.lock_refresh().await;
        if let Some(cached) = handle.cached_telemetry() {
            return Ok(cached);
        }
        let now = Instant::now();
        if let Some(cached) = self.get_fresh(now) {
            return Ok(cached);
        }
        if let Some(err) = self.get_recent_err(now) {
            return Err(err);
        }
        let snap = match handle.telemetry().await {
            Ok(snap) => snap,
            Err(err) => {
                self.store_err(Instant::now(), err.clone());
                return Err(err);
            }
        };
        let json_bytes = Arc::new(
            serde_json::to_vec(&snap)
                .unwrap_or_else(|_| br#"{"error":"telemetry serialization failed"}"#.to_vec()),
        );
        let prometheus_bytes = Arc::new(render_prometheus_metrics(&snap).into_bytes());
        let cached = Arc::new(CachedTelemetry {
            json_bytes,
            prometheus_bytes,
        });
        self.store(Instant::now(), Arc::clone(&cached));
        Ok(cached)
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_http_connection(
    mut stream: TcpStream,
    handle: ValidatorHandle,
    is_admin: bool,
    peer_ip: IpAddr,
    bound_ip: IpAddr,
    streams: Arc<StreamLimits>,
    telemetry_cache: Arc<TelemetryHttpCache>,
    public_parse_sem: Arc<Semaphore>,
) {
    let mut buf = Vec::with_capacity(2048);
    let mut resp_buf = Vec::with_capacity(2048);
    let mut write_buf = Vec::with_capacity(2048);
    let mut req_count: usize = 0;
    let metrics = handle.rpc_metrics();
    let max_body_bytes = if is_admin {
        MAX_RPC_BODY_BYTES
    } else {
        MAX_PUBLIC_RPC_BODY_BYTES
    };

    loop {
        let is_keepalive_next = req_count > 0;
        let req = match read_http_request(&mut stream, &mut buf, is_keepalive_next, max_body_bytes)
            .await
        {
            Ok(r) => r,
            Err(HttpReadError::Closed) => return,
            Err(HttpReadError::Protocol(status, reason, msg)) => {
                let _ = write_http_response(
                    &mut stream,
                    status,
                    reason,
                    "application/json; charset=utf-8",
                    None,
                    msg.as_bytes(),
                    false,
                )
                .await;
                return;
            }
        };

        req_count += 1;
        if req_count > 1 {
            metrics
                .http_keepalive_requests_total
                .fetch_add(1, Ordering::Relaxed);
        }
        let keep_alive = req.keep_alive && req_count < RPC_MAX_REQUESTS_PER_CONN;
        let is_loopback_peer = peer_ip.to_canonical().is_loopback();
        let foreign_host = !req
            .host
            .as_deref()
            .is_some_and(|h| is_local_or_bound_host(h, bound_ip));
        if foreign_host {
            let _ = write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json; charset=utf-8",
                None,
                br#"{"error":"forbidden_host"}"#,
                false,
            )
            .await;
            return;
        }
        let cross_fetch_site = req.sec_fetch_site.as_deref().is_some_and(|s| {
            !s.eq_ignore_ascii_case("same-origin") && !s.eq_ignore_ascii_case("none")
        });
        let cross_origin =
            cross_fetch_site || req.origin.as_deref().is_some_and(|o| !is_local_origin(o));
        let req_is_admin = is_admin && !cross_origin;

        if req.method == HttpMethod::Get {
            let full_path = std::str::from_utf8(&buf[req.path_range.clone()]).unwrap_or("/");
            let path = full_path.split('?').next().unwrap_or("/");
            if let Some(ws_key) = req.ws_key.clone() {
                if matches!(path, "/" | "/ws") {
                    if cross_origin || (is_loopback_peer && foreign_host) {
                        let _ = write_http_response(
                            &mut stream,
                            403,
                            "Forbidden",
                            "application/json; charset=utf-8",
                            None,
                            br#"{"error":"forbidden_origin"}"#,
                            false,
                        )
                        .await;
                        return;
                    }
                    let Some(_stream_permit) = streams.try_acquire(peer_ip, req_is_admin) else {
                        let _ = write_http_response(
                            &mut stream,
                            503,
                            "Service Unavailable",
                            "application/json; charset=utf-8",
                            None,
                            br#"{"error":"too_many_streams"}"#,
                            false,
                        )
                        .await;
                        return;
                    };
                    if buf.len() == req.total_len {
                        buf.clear();
                    } else {
                        buf.drain(..req.total_len);
                    }
                    serve_websocket_rpc(
                        &mut stream,
                        &handle,
                        req_is_admin,
                        &ws_key,
                        buf,
                        Arc::clone(&public_parse_sem),
                    )
                    .await;
                    return;
                }
            }
            let force_live =
                req_is_admin && (full_path.contains("live=1") || full_path.contains("verbose=1"));
            let path_owned = path.to_owned();
            if buf.len() == req.total_len {
                buf.clear();
            } else {
                buf.drain(..req.total_len);
            }
            let write_res = match path_owned.as_str() {
                "/" | "/dashboard" => {
                    write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        "text/html; charset=utf-8",
                        Some(DASHBOARD_CSP),
                        DASHBOARD_HTML.as_bytes(),
                        keep_alive,
                    )
                    .await
                }
                "/assets/hero.jpg" => {
                    write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        "image/jpeg",
                        None,
                        DASHBOARD_HERO_JPG,
                        keep_alive,
                    )
                    .await
                }
                "/assets/icon-192.png" => {
                    write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        "image/png",
                        None,
                        DASHBOARD_ICON_PNG,
                        keep_alive,
                    )
                    .await
                }
                "/api/events" => {
                    if !req_is_admin {
                        let _ = write_http_response(
                            &mut stream,
                            403,
                            "Forbidden",
                            "application/json; charset=utf-8",
                            None,
                            br#"{"error":"no_permission"}"#,
                            false,
                        )
                        .await;
                        return;
                    }
                    let Some(_stream_permit) = streams.try_acquire(peer_ip, true) else {
                        let _ = write_http_response(
                            &mut stream,
                            503,
                            "Service Unavailable",
                            "application/json; charset=utf-8",
                            None,
                            br#"{"error":"too_many_streams"}"#,
                            false,
                        )
                        .await;
                        return;
                    };
                    serve_telemetry_sse(&mut stream, &handle, &telemetry_cache).await;
                    return;
                }
                "/api/telemetry" => {
                    if !req_is_admin {
                        write_http_response(
                            &mut stream,
                            403,
                            "Forbidden",
                            "application/json; charset=utf-8",
                            None,
                            br#"{"error":"no_permission"}"#,
                            false,
                        )
                        .await
                    } else if !force_live {
                        match telemetry_cache.get_or_refresh(&handle).await {
                            Ok(cached) => {
                                write_http_response(
                                    &mut stream,
                                    200,
                                    "OK",
                                    "application/json; charset=utf-8",
                                    None,
                                    &cached.json_bytes,
                                    keep_alive,
                                )
                                .await
                            }
                            Err(err) => {
                                let bytes =
                                    serde_json::to_vec(&err.into_envelope()).unwrap_or_default();
                                write_http_response(
                                    &mut stream,
                                    503,
                                    "Service Unavailable",
                                    "application/json; charset=utf-8",
                                    None,
                                    &bytes,
                                    false,
                                )
                                .await
                            }
                        }
                    } else {
                        match handle.telemetry().await {
                            Ok(snap) => {
                                let bytes = serde_json::to_vec(&snap).unwrap_or_else(|_| {
                                    br#"{"error":"telemetry serialization failed"}"#.to_vec()
                                });
                                write_http_response(
                                    &mut stream,
                                    200,
                                    "OK",
                                    "application/json; charset=utf-8",
                                    None,
                                    &bytes,
                                    keep_alive,
                                )
                                .await
                            }
                            Err(err) => {
                                let bytes =
                                    serde_json::to_vec(&err.into_envelope()).unwrap_or_default();
                                write_http_response(
                                    &mut stream,
                                    503,
                                    "Service Unavailable",
                                    "application/json; charset=utf-8",
                                    None,
                                    &bytes,
                                    false,
                                )
                                .await
                            }
                        }
                    }
                }
                "/metrics" => {
                    if !req_is_admin {
                        write_http_response(
                            &mut stream,
                            403,
                            "Forbidden",
                            "application/json; charset=utf-8",
                            None,
                            br#"{"error":"no_permission"}"#,
                            false,
                        )
                        .await
                    } else {
                        match telemetry_cache.get_or_refresh(&handle).await {
                            Ok(cached) => {
                                write_http_response(
                                    &mut stream,
                                    200,
                                    "OK",
                                    "text/plain; version=0.0.4; charset=utf-8",
                                    None,
                                    &cached.prometheus_bytes,
                                    keep_alive,
                                )
                                .await
                            }
                            Err(err) => {
                                write_http_response(
                                    &mut stream,
                                    503,
                                    "Service Unavailable",
                                    "text/plain; charset=utf-8",
                                    None,
                                    err.message.as_bytes(),
                                    false,
                                )
                                .await
                            }
                        }
                    }
                }
                _ => {
                    let bytes = serde_json::to_vec(&json!({
                        "error": "not_found",
                        "path": path_owned,
                    }))
                    .unwrap_or_default();
                    write_http_response(
                        &mut stream,
                        404,
                        "Not Found",
                        "application/json; charset=utf-8",
                        None,
                        &bytes,
                        keep_alive,
                    )
                    .await
                }
            };
            if !keep_alive || write_res.is_err() {
                return;
            }
            if buf.is_empty() && buf.capacity() > 64 * 1024 {
                buf = Vec::with_capacity(2048);
            }
            continue;
        }

        if req.method != HttpMethod::Post {
            let env = RpcError::bad_syntax("Only HTTP GET and POST are supported.").into_envelope();
            let bytes = serde_json::to_vec(&env).unwrap_or_default();
            let _ = write_http_response(
                &mut stream,
                405,
                "Method Not Allowed",
                "application/json; charset=utf-8",
                None,
                &bytes,
                false,
            )
            .await;
            return;
        }

        let is_json_ct = req.content_type.as_deref().is_some_and(|ct| {
            ct.trim()
                .to_ascii_lowercase()
                .starts_with("application/json")
        });
        if cross_origin && !is_json_ct {
            let _ = write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json; charset=utf-8",
                None,
                br#"{"error":"forbidden_csrf"}"#,
                false,
            )
            .await;
            return;
        }

        let body = &buf[req.body_range.clone()];
        let is_overloaded = if !req_is_admin {
            if body.len() > MAX_PUBLIC_RPC_BODY_BYTES {
                let _ = write_http_response(
                    &mut stream,
                    413,
                    "Payload Too Large",
                    "application/json; charset=utf-8",
                    None,
                    br#"{"error":"payload_too_large"}"#,
                    false,
                )
                .await;
                return;
            }
            // Acquire the public parse semaphore strictly around pre-parse validation
            // and JSON DOM parsing, dropping the permit before dispatching to NodeRuntime.
            let parse_outcome = {
                let Ok(_permit) = public_parse_sem.try_acquire() else {
                    metrics
                        .rpc_requests_rejected_overload_total
                        .fetch_add(1, Ordering::Relaxed);
                    let env = RpcError::too_busy("Public RPC parser overloaded; try again later.")
                        .into_envelope();
                    let bytes = serde_json::to_vec(&env).unwrap_or_default();
                    let _ = write_http_response(
                        &mut stream,
                        429,
                        "Too Many Requests",
                        "application/json; charset=utf-8",
                        None,
                        &bytes,
                        false,
                    )
                    .await;
                    return;
                };
                match validate_public_json_limits(body) {
                    Ok(()) => Ok(serde_json::from_slice::<Value>(body)),
                    Err(msg) => Err(msg),
                }
            };
            match parse_outcome {
                Err(msg) => {
                    let env = RpcError::bad_syntax(msg).into_envelope();
                    let bytes = serde_json::to_vec(&env).unwrap_or_default();
                    let _ = write_http_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        None,
                        &bytes,
                        false,
                    )
                    .await;
                    return;
                }
                Ok(Err(e)) => {
                    let env = RpcError::bad_syntax(format!("Invalid JSON: {e}")).into_envelope();
                    resp_buf.clear();
                    let _ = serde_json::to_writer(&mut resp_buf, &env);
                    false
                }
                Ok(Ok(parsed)) => {
                    dispatch_parsed_json_rpc_into(parsed, &handle, req_is_admin, &mut resp_buf)
                        .await
                }
            }
        } else {
            process_json_rpc_into(body, &handle, req_is_admin, &mut resp_buf).await
        };
        if buf.len() == req.total_len {
            buf.clear();
        } else {
            buf.drain(..req.total_len);
        }
        let (status, reason) = if is_overloaded {
            (503, "Service Unavailable")
        } else {
            (200, "OK")
        };
        let write_res = write_http_response_into(
            &mut stream,
            &mut write_buf,
            status,
            reason,
            "application/json",
            None,
            &resp_buf,
            keep_alive && !is_overloaded,
        )
        .await;
        if !keep_alive || is_overloaded || write_res.is_err() {
            return;
        }
        if buf.is_empty() && buf.capacity() > 64 * 1024 {
            buf = Vec::with_capacity(2048);
        }
        if resp_buf.capacity() > 64 * 1024 {
            resp_buf = Vec::with_capacity(2048);
        }
        if write_buf.capacity() > 64 * 1024 {
            write_buf = Vec::with_capacity(2048);
        }
    }
}

/// Fast zero-allocation structural pre-check for unprivileged (public) JSON-RPC payloads.
/// Rejects oversized, deeply nested, or high-element-count JSON bodies before `serde_json`
/// expands them into a `serde_json::Value` DOM.
fn validate_public_json_limits(body: &[u8]) -> Result<(), &'static str> {
    if body.len() > MAX_PUBLIC_RPC_BODY_BYTES {
        return Err("Public JSON-RPC payload exceeds size limit.");
    }
    let mut in_string = false;
    let mut escaped = false;
    let mut depth: usize = 0;
    let mut tokens: usize = 0;
    for &b in body {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_PUBLIC_JSON_DEPTH {
                    return Err("JSON nesting depth exceeds public RPC limit.");
                }
                tokens += 1;
                if tokens > MAX_PUBLIC_JSON_TOKENS {
                    return Err("JSON structure exceeds public RPC complexity limit.");
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            b',' | b':' => {
                tokens += 1;
                if tokens > MAX_PUBLIC_JSON_TOKENS {
                    return Err("JSON structure exceeds public RPC complexity limit.");
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Parses and dispatches an unprivileged JSON-RPC payload.
pub async fn process_json_rpc_payload(body: &[u8], handle: &ValidatorHandle) -> Value {
    process_json_rpc_request(body, handle, false).await
}

#[derive(serde::Deserialize)]
struct BorrowedRpcRequest<'a> {
    method: Option<&'a str>,
    params: Option<Value>,
}

async fn dispatch_parsed_json_rpc_into(
    parsed: Value,
    handle: &ValidatorHandle,
    is_admin: bool,
    out: &mut Vec<u8>,
) -> bool {
    let write_env = |out: &mut Vec<u8>, env: &Value| {
        out.clear();
        if serde_json::to_writer(&mut *out, env).is_err() {
            out.clear();
            out.extend_from_slice(
                br#"{"result":{"status":"error","error":"internal","error_message":"serialize failed"}}"#,
            );
        }
    };
    let Value::Object(mut obj) = parsed else {
        write_env(
            out,
            &RpcError::bad_syntax("Request body must be a JSON object.").into_envelope(),
        );
        return false;
    };
    let method = match obj.remove("method") {
        None | Some(Value::Null) => {
            write_env(
                out,
                &RpcError::command_missing("Missing command entry.").into_envelope(),
            );
            return false;
        }
        Some(Value::String(m)) if m.is_empty() => {
            write_env(
                out,
                &RpcError::command_missing("Missing command entry.").into_envelope(),
            );
            return false;
        }
        Some(Value::String(m)) => m,
        Some(_) => {
            write_env(
                out,
                &RpcError::bad_syntax("Field 'method' must be a string.").into_envelope(),
            );
            return false;
        }
    };
    let params = match obj.remove("params") {
        None | Some(Value::Null) => Value::Null,
        Some(Value::Array(mut arr)) => {
            if arr.is_empty() {
                Value::Null
            } else if arr.len() == 1 && arr[0].is_object() {
                arr.swap_remove(0)
            } else {
                write_env(
                    out,
                    &RpcError::invalid_params(
                        "Field 'params' must be an array containing a single JSON object.",
                    )
                    .into_envelope(),
                );
                return false;
            }
        }
        Some(v @ Value::Object(_)) => v,
        Some(_) => {
            write_env(
                out,
                &RpcError::invalid_params("Field 'params' must be an array or object.")
                    .into_envelope(),
            );
            return false;
        }
    };
    if !is_admin && requires_admin(&method, &params) {
        write_env(
            out,
            &RpcError::no_permission("RPC admin access required.").into_envelope(),
        );
        return false;
    }
    if let Some(raw_res) = handle.call_rpc_raw(&method, &params, out) {
        return match raw_res {
            Ok(()) => false,
            Err(err) => {
                let overloaded = err.error == "tooBusy";
                write_env(out, &err.into_envelope());
                overloaded
            }
        };
    }
    let params_obj = if params.is_null() {
        Value::Object(serde_json::Map::new())
    } else {
        params
    };
    let (overloaded, env) = match handle.call_rpc(&method, params_obj).await {
        Ok(result) => (false, json!({ "result": result })),
        Err(err) => (err.error == "tooBusy", err.into_envelope()),
    };
    write_env(out, &env);
    overloaded
}

async fn process_json_rpc_into(
    body: &[u8],
    handle: &ValidatorHandle,
    is_admin: bool,
    out: &mut Vec<u8>,
) -> bool {
    // Fast path: borrow `method` from `body`, avoid `serde_json::Value` response DOM on
    // hot cached/pre-serialized reads by writing directly into `out`.
    if let Ok(req) = serde_json::from_slice::<BorrowedRpcRequest<'_>>(body) {
        if let Some(method) = req.method {
            if !method.is_empty() {
                let params = match req.params {
                    None | Some(Value::Null) => Value::Null,
                    Some(Value::Array(arr)) if arr.is_empty() => Value::Null,
                    Some(Value::Array(mut arr)) if arr.len() == 1 && arr[0].is_object() => {
                        arr.swap_remove(0)
                    }
                    Some(v @ Value::Object(_)) => v,
                    _ => {
                        let env = process_json_rpc_request(body, handle, is_admin).await;
                        out.clear();
                        let _ = serde_json::to_writer(&mut *out, &env);
                        return false;
                    }
                };
                if !is_admin && requires_admin(method, &params) {
                    let env = RpcError::no_permission("RPC admin access required.").into_envelope();
                    out.clear();
                    let _ = serde_json::to_writer(&mut *out, &env);
                    return false;
                }
                if let Some(raw_res) = handle.call_rpc_raw(method, &params, out) {
                    return match raw_res {
                        Ok(()) => false,
                        Err(err) => {
                            let overloaded = err.error == "tooBusy";
                            let env = err.into_envelope();
                            out.clear();
                            let _ = serde_json::to_writer(&mut *out, &env);
                            overloaded
                        }
                    };
                }
                let params_obj = if params.is_null() {
                    Value::Object(serde_json::Map::new())
                } else {
                    params
                };
                let (overloaded, env) = match handle.call_rpc(method, params_obj).await {
                    Ok(result) => (false, json!({ "result": result })),
                    Err(err) => (err.error == "tooBusy", err.into_envelope()),
                };
                out.clear();
                if serde_json::to_writer(&mut *out, &env).is_err() {
                    out.clear();
                    out.extend_from_slice(
                        br#"{"result":{"status":"error","error":"internal","error_message":"serialize failed"}}"#,
                    );
                }
                return overloaded;
            }
        }
    }

    let envelope = process_json_rpc_request(body, handle, is_admin).await;
    let is_overloaded = envelope
        .get("result")
        .and_then(|r| r.get("error"))
        .and_then(Value::as_str)
        == Some("tooBusy");
    out.clear();
    if serde_json::to_writer(&mut *out, &envelope).is_err() {
        out.clear();
        out.extend_from_slice(
            br#"{"result":{"status":"error","error":"internal","error_message":"serialize failed"}}"#,
        );
    }
    is_overloaded
}

async fn process_json_rpc_request(body: &[u8], handle: &ValidatorHandle, is_admin: bool) -> Value {
    if !is_admin {
        if let Err(msg) = validate_public_json_limits(body) {
            return RpcError::bad_syntax(msg).into_envelope();
        }
    }
    // Fast path: borrow `method` directly from `body` and move `params` without cloning.
    if let Ok(req) = serde_json::from_slice::<BorrowedRpcRequest<'_>>(body) {
        let Some(method) = req.method else {
            return RpcError::command_missing("Missing command entry.").into_envelope();
        };
        if method.is_empty() {
            return RpcError::command_missing("Missing command entry.").into_envelope();
        }
        let params = match req.params {
            None | Some(Value::Null) => Value::Object(serde_json::Map::new()),
            Some(Value::Array(mut arr)) => {
                if arr.is_empty() {
                    Value::Object(serde_json::Map::new())
                } else if arr.len() == 1 && arr[0].is_object() {
                    arr.swap_remove(0)
                } else {
                    return RpcError::invalid_params(
                        "Field 'params' must be an array containing a single JSON object.",
                    )
                    .into_envelope();
                }
            }
            Some(v @ Value::Object(_)) => v,
            Some(_) => {
                return RpcError::invalid_params("Field 'params' must be an array or object.")
                    .into_envelope();
            }
        };
        if !is_admin && requires_admin(method, &params) {
            return RpcError::no_permission("RPC admin access required.").into_envelope();
        }
        return match handle.call_rpc(method, params).await {
            Ok(result) => json!({ "result": result }),
            Err(err) => err.into_envelope(),
        };
    }

    // Fallback for malformed JSON, non-object bodies, or non-string `method` fields.
    let parsed: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => {
            return RpcError::bad_syntax(format!("Invalid JSON: {e}")).into_envelope();
        }
    };
    let Some(obj) = parsed.as_object() else {
        return RpcError::bad_syntax("Request body must be a JSON object.").into_envelope();
    };
    let Some(method_val) = obj.get("method") else {
        return RpcError::command_missing("Missing command entry.").into_envelope();
    };
    if !method_val.is_string() {
        return RpcError::bad_syntax("Field 'method' must be a string.").into_envelope();
    }
    RpcError::bad_syntax("Invalid JSON-RPC request.").into_envelope()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HttpMethod {
    Get,
    Post,
    Other,
}

struct HttpRequestMeta {
    method: HttpMethod,
    path_range: std::ops::Range<usize>,
    body_range: std::ops::Range<usize>,
    total_len: usize,
    ws_key: Option<String>,
    host: Option<String>,
    origin: Option<String>,
    sec_fetch_site: Option<String>,
    content_type: Option<String>,
    keep_alive: bool,
}

enum HttpReadError {
    Closed,
    Protocol(u16, &'static str, String),
}

async fn read_http_request(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    is_keepalive_next: bool,
    max_body_bytes: usize,
) -> Result<HttpRequestMeta, HttpReadError> {
    let mut chunk = [0u8; 4096];

    // If waiting for the next request on an idle keep-alive connection and no pipelined
    // bytes are buffered yet, wait up to RPC_KEEPALIVE_IDLE_TIMEOUT for the first byte.
    if buf.is_empty() && is_keepalive_next {
        match tokio::time::timeout(RPC_KEEPALIVE_IDLE_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => return Err(HttpReadError::Closed),
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) => return Err(HttpReadError::Closed),
        }
    }

    tokio::time::timeout(RPC_READ_TIMEOUT, async {
        let header_end;
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
            if buf.len() >= MAX_RPC_HEADER_BYTES {
                return Err(HttpReadError::Protocol(
                    431,
                    "Request Header Fields Too Large",
                    "headers too large".to_owned(),
                ));
            }
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| HttpReadError::Protocol(400, "Bad Request", e.to_string()))?;
            if n == 0 {
                if buf.is_empty() {
                    return Err(HttpReadError::Closed);
                }
                return Err(HttpReadError::Protocol(
                    400,
                    "Bad Request",
                    "unexpected EOF".to_owned(),
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
        }

        let header_text = std::str::from_utf8(&buf[..header_end]).map_err(|_| {
            HttpReadError::Protocol(400, "Bad Request", "invalid UTF-8 headers".to_owned())
        })?;
        let mut lines = header_text.split("\r\n");
        let req_line = lines.next().ok_or_else(|| {
            HttpReadError::Protocol(400, "Bad Request", "empty request".to_owned())
        })?;
        if req_line.contains('\r') || req_line.contains('\n') {
            return Err(HttpReadError::Protocol(
                400,
                "Bad Request",
                "bare CR/LF in request line".to_owned(),
            ));
        }
        let mut req_parts = req_line.split_whitespace();
        let method_str = req_parts.next().ok_or_else(|| {
            HttpReadError::Protocol(400, "Bad Request", "missing HTTP method".to_owned())
        })?;
        let method = if method_str.eq_ignore_ascii_case("POST") {
            HttpMethod::Post
        } else if method_str.eq_ignore_ascii_case("GET") {
            HttpMethod::Get
        } else {
            HttpMethod::Other
        };
        let path_range = if let Some(p) = req_parts.next() {
            let start = p.as_ptr() as usize - header_text.as_ptr() as usize;
            start..start + p.len()
        } else {
            0..0
        };
        let version = req_parts.next().unwrap_or("HTTP/1.1");
        let is_http_10 = version.eq_ignore_ascii_case("HTTP/1.0");

        let mut content_len: usize = 0;
        let mut has_content_len = false;
        let mut is_ws_upgrade = false;
        let mut conn_upgrade = false;
        let mut ws_version_ok = false;
        let mut ws_key: Option<String> = None;
        let mut host: Option<String> = None;
        let mut origin: Option<String> = None;
        let mut sec_fetch_site: Option<String> = None;
        let mut content_type: Option<String> = None;
        let mut conn_close = false;
        let mut conn_keep_alive = false;
        for line in lines {
            if line.contains('\r') || line.contains('\n') {
                return Err(HttpReadError::Protocol(
                    400,
                    "Bad Request",
                    "bare CR/LF in header".to_owned(),
                ));
            }
            if line.is_empty() {
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("transfer-encoding") {
                    return Err(HttpReadError::Protocol(
                        501,
                        "Not Implemented",
                        "Transfer-Encoding is not supported".to_owned(),
                    ));
                } else if key.eq_ignore_ascii_case("content-length") {
                    if has_content_len {
                        return Err(HttpReadError::Protocol(
                            400,
                            "Bad Request",
                            "duplicate Content-Length".to_owned(),
                        ));
                    }
                    has_content_len = true;
                    if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(HttpReadError::Protocol(
                            400,
                            "Bad Request",
                            "invalid Content-Length".to_owned(),
                        ));
                    }
                    content_len = val.parse::<usize>().map_err(|_| {
                        HttpReadError::Protocol(
                            400,
                            "Bad Request",
                            "invalid Content-Length".to_owned(),
                        )
                    })?;
                } else if key.eq_ignore_ascii_case("upgrade")
                    && val.eq_ignore_ascii_case("websocket")
                {
                    is_ws_upgrade = true;
                } else if key.eq_ignore_ascii_case("sec-websocket-key") {
                    ws_key = Some(val.to_owned());
                } else if key.eq_ignore_ascii_case("sec-websocket-version") {
                    ws_version_ok = val == "13";
                } else if key.eq_ignore_ascii_case("host") {
                    if host.is_some() {
                        return Err(HttpReadError::Protocol(
                            400,
                            "Bad Request",
                            "duplicate Host".to_owned(),
                        ));
                    }
                    host = Some(val.to_owned());
                } else if key.eq_ignore_ascii_case("origin") {
                    if origin.is_some() {
                        return Err(HttpReadError::Protocol(
                            400,
                            "Bad Request",
                            "duplicate Origin".to_owned(),
                        ));
                    }
                    origin = Some(val.to_owned());
                } else if key.eq_ignore_ascii_case("sec-fetch-site") {
                    if sec_fetch_site.is_some() {
                        return Err(HttpReadError::Protocol(
                            400,
                            "Bad Request",
                            "duplicate Sec-Fetch-Site".to_owned(),
                        ));
                    }
                    sec_fetch_site = Some(val.to_owned());
                } else if key.eq_ignore_ascii_case("content-type") {
                    if content_type.is_some() {
                        return Err(HttpReadError::Protocol(
                            400,
                            "Bad Request",
                            "duplicate Content-Type".to_owned(),
                        ));
                    }
                    content_type = Some(val.to_owned());
                } else if key.eq_ignore_ascii_case("connection") {
                    for token in val.split(',').map(str::trim) {
                        if token.eq_ignore_ascii_case("close") {
                            conn_close = true;
                        } else if token.eq_ignore_ascii_case("keep-alive") {
                            conn_keep_alive = true;
                        } else if token.eq_ignore_ascii_case("upgrade") {
                            conn_upgrade = true;
                        }
                    }
                }
            }
        }
        if is_ws_upgrade {
            let valid_ws = conn_upgrade
                && ws_version_ok
                && content_len == 0
                && ws_key.as_deref().is_some_and(|k| !k.is_empty());
            if !valid_ws {
                return Err(HttpReadError::Protocol(
                    400,
                    "Bad Request",
                    "invalid WebSocket upgrade".to_owned(),
                ));
            }
        } else {
            ws_key = None;
        }
        let keep_alive = if is_http_10 {
            conn_keep_alive && !conn_close
        } else {
            !conn_close
        };

        if content_len > max_body_bytes {
            return Err(HttpReadError::Protocol(
                413,
                "Payload Too Large",
                "body too large".to_owned(),
            ));
        }

        let total_needed = header_end + content_len;
        while buf.len() < total_needed {
            let need = (total_needed - buf.len()).min(chunk.len());
            let n = stream
                .read(&mut chunk[..need])
                .await
                .map_err(|e| HttpReadError::Protocol(400, "Bad Request", e.to_string()))?;
            if n == 0 {
                return Err(HttpReadError::Protocol(
                    400,
                    "Bad Request",
                    "truncated HTTP body".to_owned(),
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        Ok(HttpRequestMeta {
            method,
            path_range,
            body_range: header_end..total_needed,
            total_len: total_needed,
            ws_key,
            host,
            origin,
            sec_fetch_site,
            content_type,
            keep_alive,
        })
    })
    .await
    .unwrap_or(Err(HttpReadError::Closed))
}

async fn serve_telemetry_sse(
    stream: &mut TcpStream,
    handle: &ValidatorHandle,
    telemetry_cache: &TelemetryHttpCache,
) {
    let header = "HTTP/1.1 200 OK\r\n\
Content-Type: text/event-stream; charset=utf-8\r\n\
Cache-Control: no-cache, no-transform\r\n\
Connection: keep-alive\r\n\
X-Accel-Buffering: no\r\n\r\n";
    if tokio::time::timeout(RPC_WRITE_TIMEOUT, stream.write_all(header.as_bytes()))
        .await
        .is_err()
    {
        return;
    }

    let mut rx = handle.subscribe_telemetry();
    // Push the latest cached snapshot immediately if available; otherwise fetch once via coalesced cache.
    let initial = rx.borrow_and_update().clone();
    if let Some(cached) = initial {
        if write_sse_json(stream, &cached.json_bytes).await.is_err() {
            return;
        }
    } else if let Ok(cached) = telemetry_cache.get_or_refresh(handle).await {
        if write_sse_json(stream, &cached.json_bytes).await.is_err() {
            return;
        }
    }

    let mut keepalive = tokio::time::interval(Duration::from_secs(15));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await; // consume immediate first tick

    loop {
        tokio::select! {
            changed = rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let next = rx.borrow_and_update().clone();
                if let Some(cached) = next {
                    if write_sse_json(stream, &cached.json_bytes).await.is_err() {
                        break;
                    }
                }
            }
            _ = keepalive.tick() => {
                if tokio::time::timeout(RPC_WRITE_TIMEOUT, stream.write_all(b": keepalive\n\n"))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
}

async fn write_sse_json(stream: &mut TcpStream, json_bytes: &[u8]) -> std::io::Result<()> {
    let mut frame = Vec::with_capacity(json_bytes.len() + 8);
    frame.extend_from_slice(b"data: ");
    frame.extend_from_slice(json_bytes);
    frame.extend_from_slice(b"\n\n");
    match tokio::time::timeout(RPC_WRITE_TIMEOUT, async {
        stream.write_all(&frame).await?;
        stream.flush().await
    })
    .await
    {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "SSE write timeout",
        )),
    }
}

const MAX_WS_FRAME_BYTES: usize = 4 * 1024 * 1024;

async fn serve_websocket_rpc(
    stream: &mut TcpStream,
    handle: &ValidatorHandle,
    is_admin: bool,
    ws_key: &str,
    initial_buf: Vec<u8>,
    public_parse_sem: Arc<Semaphore>,
) {
    let accept = ws_accept_key(ws_key);
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if tokio::time::timeout(RPC_WRITE_TIMEOUT, stream.write_all(handshake.as_bytes()))
        .await
        .is_err()
    {
        return;
    }

    let max_ws_frame_bytes = if is_admin {
        MAX_WS_FRAME_BYTES
    } else {
        MAX_PUBLIC_RPC_BODY_BYTES
    };
    let mut ws_buf = WsReadBuf::new(initial_buf, max_ws_frame_bytes);
    let mut tip_rx = handle.subscribe_validated_tip();
    let mut proposed_rx: Option<tokio::sync::broadcast::Receiver<crate::handle::ProposedTxEvent>> =
        None;
    let mut proposed_tx_evict_rx: Option<tokio::sync::watch::Receiver<u64>> = None;
    let mut proposed_tx_consumed_pos: u64 = 0;
    let mut validation_rx: Option<tokio::sync::broadcast::Receiver<Arc<String>>> = None;
    let mut validated_tx_rx: Option<
        tokio::sync::broadcast::Receiver<crate::handle::ValidatedTxStreamItem>,
    > = None;
    let mut validated_tx_evict_rx: Option<tokio::sync::watch::Receiver<u64>> = None;
    let mut validated_tx_consumed_pos: u64 = 0;
    let mut consensus_rx: Option<tokio::sync::broadcast::Receiver<Arc<String>>> = None;
    let mut server_rx: Option<tokio::sync::broadcast::Receiver<Arc<String>>> = None;
    let mut manifest_rx: Option<tokio::sync::broadcast::Receiver<Arc<String>>> = None;
    let mut subs = WsSubscriptions::default();
    let mut active_path_find: Option<Value> = None;
    let mut path_find_gen: u64 = 0;
    let mut path_find_busy = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (pf_tx, mut pf_rx) = tokio::sync::mpsc::channel::<(u64, Vec<u8>)>(4);
    let mut last_pushed_seq: u32 = tip_rx.borrow().validated_seq;
    // Track client-frame idle timeout independently so outbound server pushes
    // (ledgerClosed, validations, transactions, consensusPhase, path_find) cannot reset it indefinitely.
    let idle_sleep = tokio::time::sleep(WS_READ_IDLE_TIMEOUT);
    tokio::pin!(idle_sleep);

    loop {
        tokio::select! {
            () = &mut idle_sleep => {
                break;
            }
            evicted = async {
                match validated_tx_evict_rx.as_mut() {
                    Some(rx) => rx
                        .wait_for(|&min| validated_tx_consumed_pos < min)
                        .await
                        .map(|_| ()),
                    None => std::future::pending().await,
                }
            }, if validated_tx_evict_rx.is_some() => {
                let _ = evicted;
                break;
            }
            evicted = async {
                match proposed_tx_evict_rx.as_mut() {
                    Some(rx) => rx
                        .wait_for(|&min| proposed_tx_consumed_pos < min)
                        .await
                        .map(|_| ()),
                    None => std::future::pending().await,
                }
            }, if proposed_tx_evict_rx.is_some() => {
                let _ = evicted;
                break;
            }
            frame = ws_buf.next_frame(stream) => {
                let Ok((opcode, payload)) = frame else {
                    break;
                };
                idle_sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + WS_READ_IDLE_TIMEOUT);
                match opcode {
                    0x01 => {
                        let prev_pf_gen = path_find_gen;
                        // Acquire the public parse semaphore strictly around pre-parse
                        // validation and JSON DOM parsing, dropping the permit before
                        // dispatching to NodeRuntime / handlers.
                        let parsed_res = if !is_admin {
                            let parse_attempt = {
                                match public_parse_sem.try_acquire() {
                                    Ok(_permit) => Some(parse_ws_rpc_frame(&payload, false)),
                                    Err(_) => None,
                                }
                            };
                            match parse_attempt {
                                Some(res) => res,
                                None => {
                                    handle
                                        .rpc_metrics()
                                        .rpc_requests_rejected_overload_total
                                        .fetch_add(1, Ordering::Relaxed);
                                    Err(json!({
                                        "status": "error",
                                        "type": "response",
                                        "error": "tooBusy",
                                        "error_message": "Public RPC parser overloaded; try again later.",
                                    }))
                                }
                            }
                        } else {
                            parse_ws_rpc_frame(&payload, true)
                        };
                        let resp = match parsed_res {
                            Ok(parsed) => {
                                tokio::select! {
                                    biased;
                                    evicted = async {
                                        match validated_tx_evict_rx.as_mut() {
                                            Some(rx) => rx
                                                .wait_for(|&min| validated_tx_consumed_pos < min)
                                                .await
                                                .map(|_| ()),
                                            None => std::future::pending().await,
                                        }
                                    }, if validated_tx_evict_rx.is_some() => {
                                        let _ = evicted;
                                        break;
                                    }
                                    resp = dispatch_ws_rpc_value(
                                        parsed,
                                        handle,
                                        is_admin,
                                        &mut subs,
                                        &mut active_path_find,
                                        &mut path_find_gen,
                                    ) => resp,
                                }
                            }
                            Err(err_resp) => err_resp,
                        };
                        let need_proposed =
                            subs.transactions_proposed || !subs.accounts_proposed.is_empty();
                        if need_proposed && proposed_rx.is_none() {
                            proposed_rx = Some(handle.subscribe_proposed_txs());
                            let (init_pos, evict_rx) = handle.subscribe_proposed_tx_evict();
                            proposed_tx_consumed_pos = init_pos;
                            proposed_tx_evict_rx = Some(evict_rx);
                        } else if !need_proposed && proposed_rx.is_some() {
                            proposed_rx = None;
                            proposed_tx_evict_rx = None;
                            proposed_tx_consumed_pos = 0;
                        }
                        if subs.validations && validation_rx.is_none() {
                            validation_rx = Some(handle.subscribe_validations());
                        } else if !subs.validations && validation_rx.is_some() {
                            validation_rx = None;
                        }
                        let need_validated_txs = subs.transactions
                            || !subs.accounts.is_empty()
                            || !subs.books.is_empty();
                        if need_validated_txs && validated_tx_rx.is_none() {
                            validated_tx_rx = Some(handle.subscribe_validated_txs());
                            let (init_pos, evict_rx) = handle.subscribe_validated_tx_evict();
                            validated_tx_consumed_pos = init_pos;
                            validated_tx_evict_rx = Some(evict_rx);
                        } else if !need_validated_txs && validated_tx_rx.is_some() {
                            validated_tx_rx = None;
                            validated_tx_evict_rx = None;
                            validated_tx_consumed_pos = 0;
                        }
                        if subs.consensus && consensus_rx.is_none() {
                            consensus_rx = Some(handle.subscribe_consensus_phase());
                        } else if !subs.consensus && consensus_rx.is_some() {
                            consensus_rx = None;
                        }
                        if subs.server && server_rx.is_none() {
                            server_rx = Some(handle.subscribe_server_status());
                        } else if !subs.server && server_rx.is_some() {
                            server_rx = None;
                        }
                        if subs.manifests && manifest_rx.is_none() {
                            manifest_rx = Some(handle.subscribe_manifests());
                        } else if !subs.manifests && manifest_rx.is_some() {
                            manifest_rx = None;
                        }
                        if path_find_gen != prev_pf_gen {
                            while pf_rx.try_recv().is_ok() {}
                            path_find_busy = Arc::new(std::sync::atomic::AtomicBool::new(false));
                        }
                        let bytes = serde_json::to_vec(&resp).unwrap_or_default();
                        if write_ws_frame_or_evict(
                            stream,
                            0x01,
                            &bytes,
                            &mut validated_tx_evict_rx,
                            validated_tx_consumed_pos,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    0x09 => {
                        // Ping -> Pong
                        if write_ws_frame_or_evict(
                            stream,
                            0x0A,
                            &payload,
                            &mut validated_tx_evict_rx,
                            validated_tx_consumed_pos,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    0x0A => {} // Pong
                    0x08 => {
                        // Close
                        let _ = write_ws_frame_or_evict(
                            stream,
                            0x08,
                            &[],
                            &mut validated_tx_evict_rx,
                            validated_tx_consumed_pos,
                        )
                        .await;
                        break;
                    }
                    _ => {}
                }
            }
            changed = tip_rx.changed(), if subs.ledger || active_path_find.is_some() => {
                if changed.is_err() {
                    break;
                }
                let tip = tip_rx.borrow_and_update().clone();
                let seq = tip.validated_seq;
                if seq > last_pushed_seq {
                    last_pushed_seq = seq;
                    if subs.ledger {
                        let event = build_ledger_closed_event(&tip);
                        let bytes = serde_json::to_vec(&event).unwrap_or_default();
                        if write_ws_frame_or_evict(
                            stream,
                            0x01,
                            &bytes,
                            &mut validated_tx_evict_rx,
                            validated_tx_consumed_pos,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    if let Some(pf_params) = active_path_find.clone() {
                        if path_find_busy
                            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                            .is_ok()
                        {
                            let pf_handle = handle.clone();
                            let pf_busy = Arc::clone(&path_find_busy);
                            let pf_reply = pf_tx.clone();
                            let pf_gen = path_find_gen;
                            tokio::spawn(async move {
                                struct ResetBusy(Arc<std::sync::atomic::AtomicBool>);
                                impl Drop for ResetBusy {
                                    fn drop(&mut self) {
                                        self.0.store(false, Ordering::Release);
                                    }
                                }
                                let _guard = ResetBusy(pf_busy);
                                if let Ok(mut result) =
                                    pf_handle.call_rpc("ripple_path_find", pf_params).await
                                {
                                    if let Some(map) = result.as_object_mut() {
                                        map.remove("status");
                                        map.insert("type".to_owned(), json!("path_find"));
                                        map.insert("full_reply".to_owned(), json!(true));
                                    }
                                    if let Ok(bytes) = serde_json::to_vec(&result) {
                                        let _ = pf_reply.try_send((pf_gen, bytes));
                                    }
                                }
                            });
                        }
                    }
                }
            }
            Some((pf_gen, pf_bytes)) = pf_rx.recv() => {
                if active_path_find.is_some()
                    && pf_gen == path_find_gen
                    && write_ws_frame_or_evict(
                        stream,
                        0x01,
                        &pf_bytes,
                        &mut validated_tx_evict_rx,
                        validated_tx_consumed_pos,
                    )
                    .await
                    .is_err()
                {
                    break;
                }
            }
            tx_ev = async {
                match proposed_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if proposed_rx.is_some() => {
                match tx_ev {
                    Ok(ev) => {
                        proposed_tx_consumed_pos = ev.json.end_pos();
                        if (subs.transactions_proposed
                            || ws_accounts_match(&ev.accounts, &subs.accounts_proposed))
                            && write_ws_frame_or_evict(
                                stream,
                                0x01,
                                ev.json.as_bytes(),
                                &mut validated_tx_evict_rx,
                                validated_tx_consumed_pos,
                            )
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            val_ev = async {
                match validation_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if validation_rx.is_some() => {
                match val_ev {
                    Ok(json_text) => {
                        if write_ws_frame_or_evict(
                            stream,
                            0x01,
                            json_text.as_bytes(),
                            &mut validated_tx_evict_rx,
                            validated_tx_consumed_pos,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            vtx_ev = async {
                match validated_tx_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if validated_tx_rx.is_some() => {
                match vtx_ev {
                    Ok(crate::handle::ValidatedTxStreamItem::Event {
                        json,
                        accounts,
                        books,
                    }) => {
                        validated_tx_consumed_pos = validated_tx_consumed_pos.max(json.end_pos());
                        if (subs.transactions
                            || ws_accounts_match(&accounts, &subs.accounts)
                            || ws_books_match(&books, &subs.books))
                            && write_ws_frame_or_evict(
                                stream,
                                0x01,
                                json.as_bytes(),
                                &mut validated_tx_evict_rx,
                                validated_tx_consumed_pos,
                            )
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(crate::handle::ValidatedTxStreamItem::Gap)
                    | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        // Disconnect lagging or gap-affected validated-tx clients so watchers
                        // never silently miss a validated transaction.
                        let _ = write_ws_frame_or_evict(
                            stream,
                            0x08,
                            &[],
                            &mut validated_tx_evict_rx,
                            validated_tx_consumed_pos,
                        )
                        .await;
                        break;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            phase_ev = async {
                match consensus_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if consensus_rx.is_some() => {
                match phase_ev {
                    Ok(json_text) => {
                        if write_ws_frame_or_evict(
                            stream,
                            0x01,
                            json_text.as_bytes(),
                            &mut validated_tx_evict_rx,
                            validated_tx_consumed_pos,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            srv_ev = async {
                match server_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if server_rx.is_some() => {
                match srv_ev {
                    Ok(json_text) => {
                        if write_ws_frame_or_evict(
                            stream,
                            0x01,
                            json_text.as_bytes(),
                            &mut validated_tx_evict_rx,
                            validated_tx_consumed_pos,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            man_ev = async {
                match manifest_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            }, if manifest_rx.is_some() => {
                match man_ev {
                    Ok(json_text) => {
                        if write_ws_frame_or_evict(
                            stream,
                            0x01,
                            json_text.as_bytes(),
                            &mut validated_tx_evict_rx,
                            validated_tx_consumed_pos,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

const MAX_WS_SUBSCRIBED_ACCOUNTS: usize = 64;
const MAX_WS_SUBSCRIBED_BOOKS: usize = 16;

#[derive(Debug, Default)]
struct WsSubscriptions {
    ledger: bool,
    transactions_proposed: bool,
    transactions: bool,
    validations: bool,
    consensus: bool,
    server: bool,
    manifests: bool,
    accounts: std::collections::HashSet<xrpl_crypto::AccountId>,
    accounts_proposed: std::collections::HashSet<xrpl_crypto::AccountId>,
    books: std::collections::HashSet<(xrpl_codec::Issue, xrpl_codec::Issue)>,
}

fn ws_accounts_match(
    event_accounts: &[xrpl_crypto::AccountId],
    subscribed: &std::collections::HashSet<xrpl_crypto::AccountId>,
) -> bool {
    if subscribed.is_empty() {
        return false;
    }
    event_accounts.iter().any(|acct| subscribed.contains(acct))
}

fn ws_books_match(
    event_books: &[(xrpl_codec::Issue, xrpl_codec::Issue)],
    subscribed: &std::collections::HashSet<(xrpl_codec::Issue, xrpl_codec::Issue)>,
) -> bool {
    if subscribed.is_empty() {
        return false;
    }
    event_books.iter().any(|pair| subscribed.contains(pair))
}

fn parse_ws_book_issue(v: &Value) -> Result<xrpl_codec::Issue, &'static str> {
    let obj = v.as_object().ok_or("book issue must be an object")?;
    let cur_str = obj
        .get("currency")
        .and_then(Value::as_str)
        .ok_or("book issue missing currency")?;
    if cur_str == "XRP" {
        if obj.get("issuer").is_some() {
            return Err("XRP issue must not specify issuer");
        }
        return Ok(xrpl_codec::Issue::Xrp);
    }
    let currency = if cur_str.len() == 40 {
        xrpl_codec::Currency::from_hex(cur_str).map_err(|_| "invalid hex book currency")?
    } else {
        xrpl_codec::Currency::from_iso(cur_str).map_err(|_| "invalid book currency")?
    };
    let issuer_str = obj
        .get("issuer")
        .and_then(Value::as_str)
        .ok_or("non-XRP book issue missing issuer")?;
    let issuer =
        xrpl_crypto::AccountId::from_base58(issuer_str).map_err(|_| "malformed book issuer")?;
    xrpl_codec::Issue::iou(currency, issuer).map_err(|_| "invalid book issue")
}

fn parse_ws_accounts_list(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    id: &Option<Value>,
) -> Result<Option<std::collections::HashSet<xrpl_crypto::AccountId>>, Value> {
    let Some(accts_val) = obj.get(field) else {
        return Ok(None);
    };
    let Some(accts) = accts_val.as_array() else {
        let mut err = json!({
            "status": "error",
            "type": "response",
            "error": "invalidParams",
            "error_message": format!("{field} must be an array."),
        });
        if let Some(id_val) = id {
            err["id"] = id_val.clone();
        }
        return Err(err);
    };
    let mut parsed = std::collections::HashSet::with_capacity(accts.len());
    for a in accts {
        let Some(acct_id) = a
            .as_str()
            .and_then(|s| xrpl_crypto::AccountId::from_base58(s).ok())
        else {
            let mut err = json!({
                "status": "error",
                "type": "response",
                "error": "actMalformed",
                "error_message": "Account malformed.",
            });
            if let Some(id_val) = id {
                err["id"] = id_val.clone();
            }
            return Err(err);
        };
        parsed.insert(acct_id);
    }
    Ok(Some(parsed))
}

fn parse_ws_books_list(
    obj: &serde_json::Map<String, Value>,
    id: &Option<Value>,
) -> Result<Option<std::collections::HashSet<(xrpl_codec::Issue, xrpl_codec::Issue)>>, Value> {
    let Some(books_val) = obj.get("books") else {
        return Ok(None);
    };
    let Some(books) = books_val.as_array() else {
        let mut err = json!({
            "status": "error",
            "type": "response",
            "error": "invalidParams",
            "error_message": "books must be an array.",
        });
        if let Some(id_val) = id {
            err["id"] = id_val.clone();
        }
        return Err(err);
    };
    let mut parsed = std::collections::HashSet::with_capacity(books.len());
    for b in books {
        let Some(bobj) = b.as_object() else {
            let mut err = json!({
                "status": "error",
                "type": "response",
                "error": "invalidParams",
                "error_message": "book entry must be an object.",
            });
            if let Some(id_val) = id {
                err["id"] = id_val.clone();
            }
            return Err(err);
        };
        let gets_v = bobj.get("taker_gets").ok_or_else(|| {
            let mut err = json!({
                "status": "error",
                "type": "response",
                "error": "invalidParams",
                "error_message": "book entry missing taker_gets.",
            });
            if let Some(id_val) = id {
                err["id"] = id_val.clone();
            }
            err
        })?;
        let pays_v = bobj.get("taker_pays").ok_or_else(|| {
            let mut err = json!({
                "status": "error",
                "type": "response",
                "error": "invalidParams",
                "error_message": "book entry missing taker_pays.",
            });
            if let Some(id_val) = id {
                err["id"] = id_val.clone();
            }
            err
        })?;
        let gets = parse_ws_book_issue(gets_v).map_err(|msg| {
            let mut err = json!({
                "status": "error",
                "type": "response",
                "error": "invalidParams",
                "error_message": msg,
            });
            if let Some(id_val) = id {
                err["id"] = id_val.clone();
            }
            err
        })?;
        let pays = parse_ws_book_issue(pays_v).map_err(|msg| {
            let mut err = json!({
                "status": "error",
                "type": "response",
                "error": "invalidParams",
                "error_message": msg,
            });
            if let Some(id_val) = id {
                err["id"] = id_val.clone();
            }
            err
        })?;
        parsed.insert((gets, pays));
        if bobj.get("both").and_then(Value::as_bool) == Some(true) {
            parsed.insert((pays, gets));
        }
    }
    Ok(Some(parsed))
}

fn build_ledger_subscribe_result(tip: &crate::handle::PublishedTip) -> Value {
    if tip.validated_seq == 0 {
        return json!({});
    }
    let close_time = tip
        .validated_header
        .as_ref()
        .map(|h| h.close_time)
        .unwrap_or(0);
    let mut obj = serde_json::Map::new();
    obj.insert("fee_base".to_owned(), json!(tip.fees.base_drops));
    if !tip.rules.enabled(&xrpl_tx_engine::feature_ids::XRP_FEES) {
        obj.insert("fee_ref".to_owned(), json!(10u64));
    }
    obj.insert(
        "ledger_hash".to_owned(),
        json!(hex::encode_upper(tip.validated_hash.0)),
    );
    obj.insert("ledger_index".to_owned(), json!(tip.validated_seq));
    obj.insert("ledger_time".to_owned(), json!(close_time));
    obj.insert(
        "reserve_base".to_owned(),
        json!(tip.fees.reserve_base_drops),
    );
    obj.insert(
        "reserve_inc".to_owned(),
        json!(tip.fees.reserve_increment_drops),
    );
    obj.insert(
        "validated_ledgers".to_owned(),
        json!(tip.complete_ledgers.as_ref()),
    );
    Value::Object(obj)
}

fn build_ledger_closed_event(tip: &crate::handle::PublishedTip) -> Value {
    let close_time = tip
        .validated_header
        .as_ref()
        .map(|h| h.close_time)
        .unwrap_or(0);
    let mut obj = serde_json::Map::new();
    obj.insert("type".to_owned(), json!("ledgerClosed"));
    // Match xrpld (NetworkOPs.cpp publishLedgerStreams): ledgerClosed always carries the node's
    // network id, 0 when unset (e.g. mainnet). This is the reporting field, distinct from the
    // transaction NetworkID common field (which is the one only required at id > 1024).
    obj.insert("network_id".to_owned(), json!(tip.network_id.unwrap_or(0)));
    obj.insert("ledger_index".to_owned(), json!(tip.validated_seq));
    obj.insert(
        "ledger_hash".to_owned(),
        json!(hex::encode_upper(tip.validated_hash.0)),
    );
    obj.insert("ledger_time".to_owned(), json!(close_time));
    obj.insert("fee_base".to_owned(), json!(tip.fees.base_drops));
    if !tip.rules.enabled(&xrpl_tx_engine::feature_ids::XRP_FEES) {
        obj.insert("fee_ref".to_owned(), json!(10u64));
    }
    obj.insert(
        "reserve_base".to_owned(),
        json!(tip.fees.reserve_base_drops),
    );
    obj.insert(
        "reserve_inc".to_owned(),
        json!(tip.fees.reserve_increment_drops),
    );
    if let Some(txn_count) = tip.validated_txn_count {
        obj.insert("txn_count".to_owned(), json!(txn_count));
    }
    obj.insert(
        "validated_ledgers".to_owned(),
        json!(tip.complete_ledgers.as_ref()),
    );
    Value::Object(obj)
}
fn parse_ws_rpc_frame(payload: &[u8], is_admin: bool) -> Result<Value, Value> {
    if !is_admin {
        if let Err(msg) = validate_public_json_limits(payload) {
            return Err(json!({
                "status": "error",
                "type": "response",
                "error": "badSyntax",
                "error_code": 1,
                "error_message": msg,
            }));
        }
    }
    serde_json::from_slice(payload).map_err(|e| {
        json!({
            "status": "error",
            "type": "response",
            "error": "badSyntax",
            "error_code": 1,
            "error_message": format!("Invalid JSON: {e}"),
        })
    })
}

#[cfg(test)]
async fn process_ws_rpc_frame(
    payload: &[u8],
    handle: &ValidatorHandle,
    is_admin: bool,
    subs: &mut WsSubscriptions,
    active_path_find: &mut Option<Value>,
    path_find_gen: &mut u64,
) -> Value {
    let parsed = match parse_ws_rpc_frame(payload, is_admin) {
        Ok(v) => v,
        Err(err_resp) => return err_resp,
    };
    dispatch_ws_rpc_value(
        parsed,
        handle,
        is_admin,
        subs,
        active_path_find,
        path_find_gen,
    )
    .await
}

async fn dispatch_ws_rpc_value(
    parsed: Value,
    handle: &ValidatorHandle,
    is_admin: bool,
    subs: &mut WsSubscriptions,
    active_path_find: &mut Option<Value>,
    path_find_gen: &mut u64,
) -> Value {
    let Some(obj) = parsed.as_object() else {
        return json!({
            "status": "error",
            "type": "response",
            "error": "badSyntax",
            "error_code": 1,
            "error_message": "Request must be a JSON object.",
        });
    };
    let id = obj.get("id").cloned();
    let Some(cmd) = obj.get("command").and_then(Value::as_str) else {
        let mut err = json!({
            "status": "error",
            "type": "response",
            "error": "missingCommand",
            "error_message": "Missing command entry.",
        });
        if let Some(id_val) = id {
            err["id"] = id_val;
        }
        return err;
    };

    if cmd == "subscribe" {
        let new_accts = match parse_ws_accounts_list(obj, "accounts", &id) {
            Ok(v) => v,
            Err(err) => return err,
        };
        let new_accts_prop = match parse_ws_accounts_list(obj, "accounts_proposed", &id) {
            Ok(v) => v,
            Err(err) => return err,
        };
        let new_books = match parse_ws_books_list(obj, &id) {
            Ok(v) => v,
            Err(err) => return err,
        };
        if let Some(ref accts) = new_accts {
            let projected = accts.iter().filter(|a| !subs.accounts.contains(*a)).count();
            if subs.accounts.len().saturating_add(projected) > MAX_WS_SUBSCRIBED_ACCOUNTS {
                let mut err = json!({
                    "status": "error",
                    "type": "response",
                    "error": "invalidParams",
                    "error_message": format!("Too many subscribed accounts (max {MAX_WS_SUBSCRIBED_ACCOUNTS})."),
                });
                if let Some(id_val) = id {
                    err["id"] = id_val;
                }
                return err;
            }
        }
        if let Some(ref accts) = new_accts_prop {
            let projected = accts
                .iter()
                .filter(|a| !subs.accounts_proposed.contains(*a))
                .count();
            if subs.accounts_proposed.len().saturating_add(projected) > MAX_WS_SUBSCRIBED_ACCOUNTS {
                let mut err = json!({
                    "status": "error",
                    "type": "response",
                    "error": "invalidParams",
                    "error_message": format!("Too many subscribed accounts_proposed (max {MAX_WS_SUBSCRIBED_ACCOUNTS})."),
                });
                if let Some(id_val) = id {
                    err["id"] = id_val;
                }
                return err;
            }
        }
        if let Some(ref books) = new_books {
            let projected = books.iter().filter(|b| !subs.books.contains(*b)).count();
            if subs.books.len().saturating_add(projected) > MAX_WS_SUBSCRIBED_BOOKS {
                let mut err = json!({
                    "status": "error",
                    "type": "response",
                    "error": "invalidParams",
                    "error_message": format!("Too many subscribed books (max {MAX_WS_SUBSCRIBED_BOOKS})."),
                });
                if let Some(id_val) = id {
                    err["id"] = id_val;
                }
                return err;
            }
        }
        // All validation passed; mutate subscriptions atomically.
        if let Some(accts) = new_accts {
            subs.accounts.extend(accts);
        }
        if let Some(accts) = new_accts_prop {
            subs.accounts_proposed.extend(accts);
        }
        if let Some(books) = new_books {
            subs.books.extend(books);
        }
        let mut requested_ledger = false;
        if let Some(streams) = obj.get("streams").and_then(Value::as_array) {
            for s in streams.iter().filter_map(Value::as_str) {
                match s {
                    "ledger" => {
                        subs.ledger = true;
                        requested_ledger = true;
                    }
                    "transactions_proposed" => subs.transactions_proposed = true,
                    "transactions" => subs.transactions = true,
                    "validations" => subs.validations = true,
                    "consensus" => subs.consensus = true,
                    "server" => subs.server = true,
                    "manifests" => subs.manifests = true,
                    _ => {}
                }
            }
        }
        let result = if requested_ledger {
            let tip = handle.subscribe_validated_tip().borrow().clone();
            build_ledger_subscribe_result(&tip)
        } else {
            json!({})
        };
        let mut resp = json!({
            "status": "success",
            "type": "response",
            "result": result,
        });
        if let Some(id_val) = id {
            resp["id"] = id_val;
        }
        return resp;
    }
    if cmd == "unsubscribe" {
        let rem_accts = match parse_ws_accounts_list(obj, "accounts", &id) {
            Ok(v) => v,
            Err(err) => return err,
        };
        let rem_accts_prop = match parse_ws_accounts_list(obj, "accounts_proposed", &id) {
            Ok(v) => v,
            Err(err) => return err,
        };
        let rem_books = match parse_ws_books_list(obj, &id) {
            Ok(v) => v,
            Err(err) => return err,
        };
        if let Some(streams) = obj.get("streams").and_then(Value::as_array) {
            for s in streams.iter().filter_map(Value::as_str) {
                match s {
                    "ledger" => subs.ledger = false,
                    "transactions_proposed" => subs.transactions_proposed = false,
                    "transactions" => subs.transactions = false,
                    "validations" => subs.validations = false,
                    "consensus" => subs.consensus = false,
                    "server" => subs.server = false,
                    "manifests" => subs.manifests = false,
                    _ => {}
                }
            }
        }
        if let Some(accts) = rem_accts {
            for acct_id in accts {
                subs.accounts.remove(&acct_id);
            }
        }
        if let Some(accts) = rem_accts_prop {
            for acct_id in accts {
                subs.accounts_proposed.remove(&acct_id);
            }
        }
        if let Some(books) = rem_books {
            for book in books {
                subs.books.remove(&book);
            }
        }
        let mut resp = json!({
            "status": "success",
            "type": "response",
            "result": {},
        });
        if let Some(id_val) = id {
            resp["id"] = id_val;
        }
        return resp;
    }

    if cmd == "path_find" {
        let wrap_err = |error: &str, code: Option<i32>, message: &str| {
            let mut resp = json!({
                "status": "error",
                "type": "response",
                "error": error,
                "error_message": message,
            });
            if let Some(c) = code {
                resp["error_code"] = json!(c);
            }
            if let Some(ref id_val) = id {
                resp["id"] = id_val.clone();
            }
            resp
        };
        let wrap_ok = |result: Value| {
            let mut resp = json!({
                "status": "success",
                "type": "response",
                "result": result,
            });
            if let Some(ref id_val) = id {
                resp["id"] = id_val.clone();
            }
            resp
        };
        match obj.get("subcommand").and_then(Value::as_str) {
            Some("create") => {
                let valid_src = obj
                    .get("source_account")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty());
                if !valid_src {
                    return wrap_err("invalidParams", Some(31), "Missing field 'source_account'.");
                }
                if obj.get("destination_amount").is_none() {
                    return wrap_err(
                        "invalidParams",
                        Some(31),
                        "Missing field 'destination_amount'.",
                    );
                }
                let mut pf_params = obj.clone();
                pf_params.remove("command");
                pf_params.remove("id");
                pf_params.remove("subcommand");
                let pf_val = Value::Object(pf_params);
                return match handle.call_rpc("ripple_path_find", pf_val.clone()).await {
                    Ok(mut result) => {
                        *active_path_find = Some(pf_val);
                        *path_find_gen = path_find_gen.wrapping_add(1);
                        if let Some(res_obj) = result.as_object_mut() {
                            res_obj.remove("status");
                            res_obj.insert("full_reply".to_owned(), json!(true));
                        }
                        wrap_ok(result)
                    }
                    Err(err) => wrap_err(err.error, err.code, &err.message),
                };
            }
            Some("status") => {
                let Some(pf_val) = active_path_find.clone() else {
                    return wrap_err(
                        "noCurrent",
                        Some(18),
                        "No path_find request is currently active.",
                    );
                };
                return match handle.call_rpc("ripple_path_find", pf_val).await {
                    Ok(mut result) => {
                        if let Some(res_obj) = result.as_object_mut() {
                            res_obj.remove("status");
                            res_obj.insert("full_reply".to_owned(), json!(true));
                        }
                        wrap_ok(result)
                    }
                    Err(err) => wrap_err(err.error, err.code, &err.message),
                };
            }
            Some("close") => {
                if active_path_find.take().is_some() {
                    *path_find_gen = path_find_gen.wrapping_add(1);
                    return wrap_ok(json!({
                        "closed": true,
                        "status": "success",
                    }));
                }
                return wrap_err(
                    "noCurrent",
                    Some(18),
                    "No path_find request is currently active.",
                );
            }
            Some(other) => {
                return wrap_err(
                    "invalidParams",
                    Some(31),
                    &format!("Invalid subcommand '{other}'."),
                );
            }
            None => {
                return wrap_err("invalidParams", Some(31), "Missing field 'subcommand'.");
            }
        }
    }

    if !is_admin && requires_admin(cmd, &parsed) {
        let mut err = json!({
            "status": "error",
            "type": "response",
            "error": "noPermission",
            "error_code": 6,
            "error_message": "RPC admin access required.",
        });
        if let Some(id_val) = id {
            err["id"] = id_val;
        }
        return err;
    }

    let mut params = obj.clone();
    params.remove("command");
    params.remove("id");
    match handle.call_rpc(cmd, Value::Object(params)).await {
        Ok(mut result) => {
            if let Some(res_obj) = result.as_object_mut() {
                res_obj.remove("status");
            }
            let mut resp = json!({
                "status": "success",
                "type": "response",
                "result": result,
            });
            if let Some(id_val) = id {
                resp["id"] = id_val;
            }
            resp
        }
        Err(err) => {
            let mut resp = json!({
                "status": "error",
                "type": "response",
                "error": err.error,
                "error_message": err.message,
            });
            if let Some(code) = err.code {
                resp["error_code"] = json!(code);
            }
            if let Some(id_val) = id {
                resp["id"] = id_val;
            }
            resp
        }
    }
}

struct WsReadBuf {
    buf: Vec<u8>,
    max_frame_bytes: usize,
}

impl WsReadBuf {
    fn new(initial: Vec<u8>, max_frame_bytes: usize) -> Self {
        Self {
            buf: initial,
            max_frame_bytes,
        }
    }

    fn try_parse_frame(&mut self) -> std::io::Result<Option<(u8, Vec<u8>)>> {
        if self.buf.len() < 2 {
            return Ok(None);
        }
        let b0 = self.buf[0];
        let b1 = self.buf[1];
        if (b0 & 0x70) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "non-zero WebSocket RSV bits",
            ));
        }
        let opcode = b0 & 0x0F;
        if (b1 & 0x80) == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unmasked WebSocket client frame",
            ));
        }
        let len_byte = b1 & 0x7F;
        let (payload_len, hdr_len) = match len_byte {
            0..=125 => (usize::from(len_byte), 2usize),
            126 => {
                if self.buf.len() < 4 {
                    return Ok(None);
                }
                (
                    usize::from(u16::from_be_bytes([self.buf[2], self.buf[3]])),
                    4,
                )
            }
            _ => {
                if self.buf.len() < 10 {
                    return Ok(None);
                }
                let Ok(ext_bytes) = self.buf[2..10].try_into() else {
                    return Ok(None);
                };
                let ext = u64::from_be_bytes(ext_bytes);
                let len = usize::try_from(ext).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too big")
                })?;
                (len, 10)
            }
        };
        if (opcode & 0x08) != 0 && payload_len > 125 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "WebSocket control frame exceeds 125 bytes",
            ));
        }
        if payload_len > self.max_frame_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "WebSocket frame exceeds limit",
            ));
        }
        let mask_end = hdr_len + 4;
        let frame_end = mask_end.checked_add(payload_len).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "frame size overflow")
        })?;
        if self.buf.len() < frame_end {
            return Ok(None);
        }
        let mask = [
            self.buf[hdr_len],
            self.buf[hdr_len + 1],
            self.buf[hdr_len + 2],
            self.buf[hdr_len + 3],
        ];
        let mut payload = self.buf[mask_end..frame_end].to_vec();
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        if self.buf.len() == frame_end {
            self.buf.clear();
        } else {
            self.buf.drain(..frame_end);
        }
        if self.buf.is_empty() && self.buf.capacity() > 64 * 1024 {
            self.buf = Vec::with_capacity(2048);
        }
        Ok(Some((opcode, payload)))
    }

    async fn next_frame(&mut self, stream: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(frame) = self.try_parse_frame()? {
                return Ok(frame);
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "WebSocket closed",
                ));
            }
            self.buf.extend_from_slice(&chunk[..n]);
            if self.buf.len() > self.max_frame_bytes + 14 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "WebSocket buffer exceeds limit",
                ));
            }
        }
    }
}

async fn write_ws_frame_or_evict(
    stream: &mut TcpStream,
    opcode: u8,
    payload: &[u8],
    evict_rx: &mut Option<tokio::sync::watch::Receiver<u64>>,
    consumed_pos: u64,
) -> std::io::Result<()> {
    if let Some(rx) = evict_rx.as_mut() {
        tokio::select! {
            biased;
            evicted = rx.wait_for(|&min| consumed_pos < min) => {
                let _ = evicted;
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    "WS slow validated-tx consumer evicted",
                ))
            }
            res = write_ws_frame(stream, opcode, payload) => res,
        }
    } else {
        write_ws_frame(stream, opcode, payload).await
    }
}

async fn write_ws_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(10 + payload.len());
    out.push(0x80 | (opcode & 0x0F));
    if payload.len() <= 125 {
        out.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        out.push(126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    match tokio::time::timeout(RPC_WRITE_TIMEOUT, async {
        stream.write_all(&out).await?;
        stream.flush().await
    })
    .await
    {
        Ok(res) => res,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "WS write timeout",
        )),
    }
}

/// Computes RFC 6455 `Sec-WebSocket-Accept = Base64(SHA1(key + GUID))`.
fn ws_accept_key(key: &str) -> String {
    const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut input = Vec::with_capacity(key.len() + GUID.len());
    input.extend_from_slice(key.trim().as_bytes());
    input.extend_from_slice(GUID.as_bytes());
    let digest = sha1_digest(&input);
    base64_encode(&digest)
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    csp: Option<&str>,
    body: &[u8],
    keep_alive: bool,
) -> std::io::Result<()> {
    let mut scratch = Vec::with_capacity(256 + body.len());
    write_http_response_into(
        stream,
        &mut scratch,
        status,
        reason,
        content_type,
        csp,
        body,
        keep_alive,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn write_http_response_into(
    stream: &mut TcpStream,
    frame: &mut Vec<u8>,
    status: u16,
    reason: &str,
    content_type: &str,
    csp: Option<&str>,
    body: &[u8],
    keep_alive: bool,
) -> std::io::Result<()> {
    use std::io::Write as _;
    frame.clear();
    let _ = write!(
        frame,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
    );
    if let Some(policy) = csp {
        frame.extend_from_slice(b"Content-Security-Policy: ");
        frame.extend_from_slice(policy.as_bytes());
        frame.extend_from_slice(b"\r\n");
    }
    if keep_alive {
        let _ = write!(
            frame,
            "Content-Length: {}\r\nConnection: keep-alive\r\nKeep-Alive: timeout={}, max={}\r\n\r\n",
            body.len(),
            RPC_KEEPALIVE_IDLE_TIMEOUT.as_secs(),
            RPC_MAX_REQUESTS_PER_CONN
        );
    } else {
        let _ = write!(
            frame,
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
    }
    frame.extend_from_slice(body);
    tokio::time::timeout(RPC_WRITE_TIMEOUT, stream.write_all(frame))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "RPC write timeout"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ValidatorConfig;
    use crate::node::ValidatorNode;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/validator_unit_tmp")
            .join(format!(
                "{}_{}_{}",
                name,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    fn tip_with_network_id(network_id: Option<u32>) -> crate::handle::PublishedTip {
        crate::handle::PublishedTip {
            validated_seq: 7,
            validated_hash: xrpl_crypto::Hash256([0xAB; 32]),
            lcl_seq: 0,
            lcl_hash: xrpl_crypto::Hash256::ZERO,
            validated_header: None,
            validated_snapshot: None,
            rules: xrpl_tx_engine::Rules::default(),
            fees: xrpl_tx_engine::FeeSettings::default(),
            durable_seq: 0,
            durable_hash: xrpl_crypto::Hash256::ZERO,
            ledger_closed_envelope: std::sync::Arc::from([]),
            ledger_header_envelope: None,
            header_raw_hex: None,
            header_meta_json: None,
            tx_store: std::sync::Arc::new(xrpl_nodestore::MemoryNodeStore::new()),
            recent_validated: std::sync::Arc::from([]),
            recent_snapshots: std::sync::Arc::from([]),
            network_id,
            complete_ledgers: std::sync::Arc::from("empty"),
            validated_txn_count: None,
        }
    }

    // xrpld (NetworkOPs.cpp publishLedgerStreams) always reports network_id on ledgerClosed,
    // 0 when unset. Reserved ids (<= 1024, including mainnet's 0) must still appear.
    #[test]
    fn ledger_closed_always_reports_network_id() {
        let ev = build_ledger_closed_event(&tip_with_network_id(None));
        assert_eq!(ev["type"], "ledgerClosed");
        assert_eq!(ev["network_id"], 0);
        // A reserved id (<= 1024) must still be reported, not dropped.
        let ev = build_ledger_closed_event(&tip_with_network_id(Some(1000)));
        assert_eq!(ev["network_id"], 1000);
        let ev = build_ledger_closed_event(&tip_with_network_id(Some(7777)));
        assert_eq!(ev["network_id"], 7777);
    }

    #[tokio::test]
    async fn json_rpc_methods_and_error_codes_work() {
        let dir = temp_dir("rpc_unit");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.rpc_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;

        let running = ValidatorNode::start(cfg).await.unwrap();
        let h = running.handle();

        // Missing method -> commandMissing (47)
        let missing = process_json_rpc_payload(br#"{"params":[{}]}"#, &h).await;
        assert_eq!(missing["result"]["error"], "commandMissing");
        assert_eq!(missing["result"]["error_code"], 47);

        // Unknown method -> unknownCmd (32)
        let unk = process_json_rpc_payload(br#"{"method":"nope","params":[{}]}"#, &h).await;
        assert_eq!(unk["result"]["error"], "unknownCmd");
        assert_eq!(unk["result"]["error_code"], 32);

        // server_info & consensus_info
        let si = process_json_rpc_payload(br#"{"method":"server_info","params":[{}]}"#, &h).await;
        assert_eq!(si["result"]["status"], "success");
        assert_eq!(si["result"]["info"]["validated_ledger"]["seq"], 1);

        let ci =
            process_json_rpc_request(br#"{"method":"consensus_info","params":[{}]}"#, &h, true)
                .await;
        assert_eq!(ci["result"]["status"], "success");
        assert!(ci["result"]["info"]["proposers"].is_u64());

        // feature invalidParams (31) & badFeature (40)
        let f_bad_type = process_json_rpc_request(
            br#"{"method":"feature","params":[{"feature":123}]}"#,
            &h,
            true,
        )
        .await;
        assert_eq!(f_bad_type["result"]["error_code"], 31);

        let f_unk = process_json_rpc_request(
            br#"{"method":"feature","params":[{"feature":"NoSuch"}]}"#,
            &h,
            true,
        )
        .await;
        assert_eq!(f_unk["result"]["error_code"], 40);

        let f_all =
            process_json_rpc_request(br#"{"method":"feature","params":[{}]}"#, &h, true).await;
        assert_eq!(f_all["result"]["status"], "success");
        assert!(f_all["result"]["features"].as_object().unwrap().len() >= 96);

        // account_info actMalformed (35) & actNotFound (19) & Genesis success
        let a_bad = process_json_rpc_payload(
            br#"{"method":"account_info","params":[{"account":"bad"}]}"#,
            &h,
        )
        .await;
        assert_eq!(a_bad["result"]["error_code"], 35);

        let a_gen = process_json_rpc_payload(
            br#"{"method":"account_info","params":[{"account":"rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"}]}"#,
            &h,
        )
        .await;
        assert_eq!(a_gen["result"]["status"], "success");
        assert_eq!(
            a_gen["result"]["account_data"]["Balance"],
            "100000000000000000"
        );

        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    async fn read_one_http_response(stream: &mut TcpStream) -> (String, String) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF reading HTTP headers");
            buf.extend_from_slice(&tmp[..n]);
        };
        let head = std::str::from_utf8(&buf[..header_end - 4])
            .unwrap()
            .to_owned();
        let content_len = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);
        let total = header_end + content_len;
        while buf.len() < total {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF reading HTTP body");
            buf.extend_from_slice(&tmp[..n]);
        }
        let body = String::from_utf8(buf[header_end..total].to_vec()).unwrap();
        (head, body)
    }

    async fn raw_http_call(addr: SocketAddr, req_str: &str) -> (String, String) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(req_str.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        read_one_http_response(&mut stream).await
    }

    #[tokio::test]
    async fn rpc_connection_cap_rejects_excess_connections() {
        let dir = temp_dir("rpc_connection_cap");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.rpc_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.resolved_node_db_path = dir.clone();
        let running = ValidatorNode::start(cfg).await.unwrap();
        let addr = running.handle().rpc_addr().unwrap();
        let mut held = Vec::new();
        for _ in 0..MAX_RPC_ADMIN_CONNECTIONS {
            held.push(TcpStream::connect(addr).await.unwrap());
        }
        let mut excess = TcpStream::connect(addr).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), excess.read(&mut [0]))
                .await
                .expect("excess connection must be closed immediately")
                .unwrap(),
            0
        );
        // A connection within the cap must still be usable.
        held[0]
            .write_all(b"GET /dashboard HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        held[0].read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 OK"));
        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn http_keep_alive_reuses_connection_and_tracks_metrics() {
        let dir = temp_dir("rpc_keepalive");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.rpc_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        let running = ValidatorNode::start(cfg).await.unwrap();
        let handle = running.handle();
        let addr = handle.rpc_addr().unwrap();

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let body = r#"{"method":"ledger_closed","params":[{}]}"#;
        for i in 0..5 {
            let conn_hdr = if i == 4 { "close" } else { "keep-alive" };
            let req = format!(
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let (head, resp_body) = read_one_http_response(&mut stream).await;
            assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
            if i == 4 {
                assert!(head.contains("Connection: close"), "{head}");
            } else {
                assert!(head.contains("Connection: keep-alive"), "{head}");
            }
            let val: Value = serde_json::from_str(&resp_body).unwrap();
            assert_eq!(val["result"]["status"], "success");
            assert_eq!(val["result"]["ledger_index"], 1);
        }
        // After Connection: close, server must close the socket.
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);

        let metrics = handle.rpc_metrics();
        assert_eq!(
            metrics
                .http_connections_accepted_total
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            metrics
                .http_keepalive_requests_total
                .load(Ordering::Relaxed),
            4
        );

        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn per_ip_connection_tracker_enforces_remote_cap_and_releases_on_drop() {
        let tracker = Arc::new(IpConnectionTracker::new(2));
        let remote: IpAddr = "203.0.113.10".parse().unwrap();
        let p1 = tracker.try_acquire(remote, false, 128).expect("first");
        let p2 = tracker.try_acquire(remote, false, 128).expect("second");
        assert!(
            tracker.try_acquire(remote, false, 128).is_none(),
            "third remote should be rejected"
        );
        drop(p1);
        let p3 = tracker.try_acquire(remote, false, 128).expect("slot freed");
        drop(p2);
        drop(p3);
        assert!(tracker.counts.lock().unwrap().is_empty());
    }

    #[test]
    fn ipv6_connection_tracker_groups_by_slash64_prefix_and_exempts_loopback() {
        let tracker = Arc::new(IpConnectionTracker::new(2));
        let v6_a: IpAddr = "2001:db8:abcd:1::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:abcd:1::2".parse().unwrap();
        let v6_c: IpAddr = "2001:db8:abcd:1::ffff".parse().unwrap();
        let v6_other_prefix: IpAddr = "2001:db8:abcd:2::1".parse().unwrap();
        let v6_loopback: IpAddr = "::1".parse().unwrap();

        let p1 = tracker.try_acquire(v6_a, false, 128).expect("first in /64");
        let p2 = tracker
            .try_acquire(v6_b, false, 128)
            .expect("second in /64");
        assert!(
            tracker.try_acquire(v6_c, false, 128).is_none(),
            "third distinct IPv6 address in the same /64 must be rejected"
        );
        let p_other = tracker
            .try_acquire(v6_other_prefix, false, 128)
            .expect("different /64 should have its own quota");
        let lb1 = tracker.try_acquire(v6_loopback, false, 128).expect("lb1");
        let lb2 = tracker.try_acquire(v6_loopback, false, 128).expect("lb2");
        let lb3 = tracker
            .try_acquire(v6_loopback, false, 128)
            .expect("loopback ::1 should use global cap");
        drop((p1, p2, p_other, lb1, lb2, lb3));
        assert!(tracker.counts.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn public_connection_exhaustion_does_not_lock_out_admin() {
        let dir = temp_dir("rpc_admin_pool_isolation");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.rpc_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.rpc_admin = vec!["127.0.0.1".to_owned()];
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        let running = ValidatorNode::start(cfg).await.unwrap();
        let addr = running.handle().rpc_addr().unwrap();

        // Exhaust all MAX_RPC_PUBLIC_CONNECTIONS from non-admin 127.0.0.2.
        let mut held_public = Vec::with_capacity(MAX_RPC_PUBLIC_CONNECTIONS);
        for _ in 0..MAX_RPC_PUBLIC_CONNECTIONS {
            let sock = tokio::net::TcpSocket::new_v4().unwrap();
            sock.bind("127.0.0.2:0".parse().unwrap()).unwrap();
            held_public.push(sock.connect(addr).await.unwrap());
        }

        // One more non-admin connection must be rejected immediately.
        let excess_sock = tokio::net::TcpSocket::new_v4().unwrap();
        excess_sock.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        let mut excess_public = excess_sock.connect(addr).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), excess_public.read(&mut [0]))
                .await
                .expect("excess public connection must be closed immediately")
                .unwrap(),
            0
        );

        // Admin 127.0.0.1 must still succeed for GET /metrics and POST consensus_info.
        let mut admin_metrics = TcpStream::connect(addr).await.unwrap();
        admin_metrics
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let (metrics_head, _) = read_one_http_response(&mut admin_metrics).await;
        assert!(
            metrics_head.starts_with("HTTP/1.1 200 OK"),
            "admin /metrics must remain reachable: {metrics_head}"
        );

        let body = r#"{"method":"consensus_info","params":[{}]}"#;
        let req = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut admin_rpc = TcpStream::connect(addr).await.unwrap();
        admin_rpc.write_all(req.as_bytes()).await.unwrap();
        let (rpc_head, rpc_body) = read_one_http_response(&mut admin_rpc).await;
        assert!(
            rpc_head.starts_with("HTTP/1.1 200 OK"),
            "admin consensus_info must remain reachable: {rpc_head}"
        );
        let parsed: Value = serde_json::from_str(&rpc_body).unwrap();
        assert_eq!(parsed["result"]["status"], "success");

        drop(held_public);
        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn rpc_read_deadline_covers_headers_and_body() {
        let dir = temp_dir("rpc_read_deadline");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.rpc_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.resolved_node_db_path = dir.clone();
        let running = ValidatorNode::start(cfg).await.unwrap();
        let addr = running.handle().rpc_addr().unwrap();
        let mut header = TcpStream::connect(addr).await.unwrap();
        let mut body = TcpStream::connect(addr).await.unwrap();
        header.write_all(b"POST / HTTP/1.1\r\nHost:").await.unwrap();
        body.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n{")
            .await
            .unwrap();
        tokio::time::timeout(RPC_READ_TIMEOUT + Duration::from_secs(2), async {
            assert_eq!(header.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(body.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .expect("incomplete RPC requests must hit the read deadline");
        let (head, _) =
            raw_http_call(addr, "GET /dashboard HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(head.starts_with("HTTP/1.1 200 OK"));
        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn admin_methods_require_peer_in_rpc_admin_allowlist() {
        for (allowlist, expected_admin) in [
            ("192.0.2.9, ::1", false),
            ("127.0.0.0/24", true),
            ("", false),
        ] {
            let dir = temp_dir("rpc_admin");
            let ini = format!("[server]\nport_rpc\n[port_rpc]\nip = 127.0.0.1\nport = 5005\nprotocol = http\nadmin = {allowlist}\n");
            let mut cfg = ValidatorConfig::from_ini_str(&ini, &dir).unwrap();
            cfg.rpc_addr.as_mut().unwrap().set_port(0);
            cfg.start_fresh = true;
            let running = ValidatorNode::start(cfg).await.unwrap();
            let handle = running.handle();
            let addr = handle.rpc_addr().unwrap();
            for (method, success) in [
                ("submit", false),
                ("feature", true),
                ("consensus_info", true),
                ("server_info", true),
            ] {
                let payload = json!({"method": method, "params": [{}]}).to_string();
                let request = format!("POST / HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 192.0.2.9\r\nContent-Length: {}\r\n\r\n{payload}", payload.len());
                let (_, body) = raw_http_call(addr, &request).await;
                let response: Value = serde_json::from_str(&body).unwrap();
                if !expected_admin && method != "server_info" {
                    assert_eq!(response["result"]["error"], "noPermission", "{response}");
                } else if success {
                    assert_eq!(response["result"]["status"], "success", "{response}");
                } else {
                    assert_eq!(response["result"]["error"], "invalidParams", "{response}");
                }
            }
            let read = json!({"feature": "fixDirectoryLimit"});
            let feature_id = xrpl_tx_engine::feature_ids::FIX_DIRECTORY_LIMIT.to_string();
            let before = handle.call_rpc("feature", read.clone()).await.unwrap();
            let before = before[&feature_id]["vetoed"].as_bool().unwrap_or(false);
            let payload = json!({"method": "feature", "params": [{"feature": "fixDirectoryLimit", "vetoed": !before}]}).to_string();
            let request = format!(
                "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{payload}",
                payload.len()
            );
            let (_, body) = raw_http_call(addr, &request).await;
            let response: Value = serde_json::from_str(&body).unwrap();
            if expected_admin {
                assert_eq!(response["result"]["status"], "success", "{response}");
            } else {
                assert_eq!(response["result"]["error"], "noPermission", "{response}");
            }
            let after = handle.call_rpc("feature", read).await.unwrap();
            assert_eq!(
                after[&feature_id]["vetoed"].as_bool().unwrap_or(false),
                if expected_admin { !before } else { before }
            );
            running.shutdown().await.unwrap();
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[tokio::test]
    async fn http_dashboard_telemetry_metrics_and_post_compat_work() {
        let dir = temp_dir("rpc_http_routes");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.rpc_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        cfg.amendments = xrpl_tx_engine::AMENDMENTS_96
            .iter()
            .map(|a| (a.id, a.name.to_owned()))
            .collect();

        let running = ValidatorNode::start(cfg).await.unwrap();
        let rpc_addr = running.handle().rpc_addr().unwrap();

        // 1. GET / and GET /dashboard return 200 HTML with XRP Brand Toolkit 2026 tokens & zero CDNs
        for path in ["/", "/dashboard"] {
            let (head, body) = raw_http_call(
                rpc_addr,
                &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert!(head.starts_with("HTTP/1.1 200 OK"), "head={head}");
            assert!(head.contains("Content-Type: text/html; charset=utf-8"));
            assert!(head.contains("Content-Security-Policy:"));
            assert!(head.contains("X-Content-Type-Options: nosniff"));
            assert!(body.contains("#141414"));
            assert!(body.contains("#21E46B"));
            assert!(body.contains("/assets/icon-192.png"));
            assert!(body.contains("/assets/hero.jpg"));
            assert!(!body.contains("https://"));
            assert!(!body.contains("http://"));
            assert!(!body.contains("innerHTML"));
        }

        // 1b. Self-hosted brand assets return 200 with expected content types and binary headers
        for (asset_path, expected_ct, magic) in [
            ("/assets/hero.jpg", "image/jpeg", &[0xFFu8, 0xD8, 0xFF][..]),
            (
                "/assets/icon-192.png",
                "image/png",
                &[0x89u8, b'P', b'N', b'G'][..],
            ),
        ] {
            let mut stream = tokio::net::TcpStream::connect(rpc_addr).await.unwrap();
            stream
                .write_all(
                    format!(
                        "GET {asset_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).await.unwrap();
            let split = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("HTTP header separator");
            let a_head = std::str::from_utf8(&raw[..split]).unwrap();
            let a_body = &raw[split + 4..];
            assert!(a_head.starts_with("HTTP/1.1 200 OK"), "head={a_head}");
            assert!(a_head.contains(&format!("Content-Type: {expected_ct}")));
            assert!(
                a_body.starts_with(magic),
                "unexpected magic for {asset_path}"
            );
        }

        // 2. GET /api/telemetry returns complete JSON snapshot without secrets
        let (t_head, t_body) = raw_http_call(
            rpc_addr,
            "GET /api/telemetry?verbose=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(t_head.starts_with("HTTP/1.1 200 OK"));
        assert!(t_head.contains("Content-Type: application/json; charset=utf-8"));
        assert!(!t_body.contains("validation_seed"));
        assert!(!t_body.contains("node_private_key"));
        let tel: Value = serde_json::from_str(&t_body).unwrap();
        assert_eq!(tel["schema_version"], 1);
        assert!(tel["node"]["pubkey_node"]
            .as_str()
            .unwrap()
            .starts_with('n'));
        assert_eq!(tel["ledger"]["lcl"]["ledger_seq"], 1);
        assert_eq!(tel["ledger"]["drops_conserved"], true);
        assert_eq!(tel["amendments"]["summary"]["mainnet_96_total"], 96);
        assert_eq!(tel["amendments"]["summary"]["mainnet_96_enabled"], 96);
        assert_eq!(tel["amendments"]["flag_ledger"]["next_flag_seq"], 256);
        assert_eq!(tel["amendments"]["flag_ledger"]["ledgers_until_flag"], 255);
        assert_eq!(tel["nodestore"]["backend"], "Bonneville");
        assert!(tel["nodestore"]["object_count"].as_u64().unwrap() > 0);
        assert!(tel["overlay"]["message_counters"]["rx"]
            .get("mtPING")
            .is_some());

        // 3. GET /metrics returns Prometheus 0.0.4 text format
        let (m_head, m_body) = raw_http_call(
            rpc_addr,
            "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(m_head.starts_with("HTTP/1.1 200 OK"));
        assert!(m_head.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8"));
        assert!(m_body.contains("# TYPE xrpl_ledger_seq gauge"));
        assert!(m_body.contains("xrpl_ledger_seq 1\n"));
        assert!(m_body.contains("xrpl_validated_ledger_seq 1\n"));
        assert!(m_body.contains("xrpl_total_drops 100000000000000000\n"));
        assert!(m_body.contains("xrpl_amendments_mainnet96_enabled 96\n"));
        assert!(m_body.contains("xrpl_flag_ledger_countdown 255\n"));
        assert!(m_body.contains("xrpl_overlay_messages_total{direction=\"rx\",type=\"mtPING\"}"));

        // 3b. GET /api/events streams text/event-stream with an initial JSON frame
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut stream = tokio::net::TcpStream::connect(rpc_addr).await.unwrap();
            stream
                .write_all(b"GET /api/events HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\n\r\n")
                .await
                .unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
            loop {
                let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp))
                    .await
                    .expect("SSE frame timeout")
                    .unwrap();
                assert!(n > 0, "SSE stream closed unexpectedly");
                buf.extend_from_slice(&tmp[..n]);
                if let Ok(s) = std::str::from_utf8(&buf) {
                    if s.contains("data: {") && s.contains("\n\n") {
                        break;
                    }
                }
            }
            let sse_text = String::from_utf8(buf).unwrap();
            assert!(sse_text.starts_with("HTTP/1.1 200 OK"));
            assert!(sse_text.contains("Content-Type: text/event-stream; charset=utf-8"));
            assert!(sse_text.contains("Cache-Control: no-cache"));
            let data_line = sse_text
                .lines()
                .find(|l| l.starts_with("data: "))
                .expect("missing SSE data line");
            let sse_val: Value = serde_json::from_str(&data_line["data: ".len()..]).unwrap();
            assert_eq!(sse_val["schema_version"], 1);
            assert_eq!(sse_val["ledger"]["lcl"]["ledger_seq"], 1);
        }

        // 4. GET /unknown -> 404; PUT / -> 405; POST / -> 200 JSON-RPC
        let (nf_head, _) = raw_http_call(
            rpc_addr,
            "GET /unknown HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(nf_head.starts_with("HTTP/1.1 404 Not Found"));

        let (put_head, _) = raw_http_call(
            rpc_addr,
            "PUT / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(put_head.starts_with("HTTP/1.1 405 Method Not Allowed"));

        let rpc_req_body = r#"{"method":"server_info","params":[{}]}"#;
        let (post_head, post_body) = raw_http_call(
            rpc_addr,
            &format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                rpc_req_body.len(),
                rpc_req_body
            ),
        )
        .await;
        assert!(post_head.starts_with("HTTP/1.1 200 OK"));
        let post_val: Value = serde_json::from_str(&post_body).unwrap();
        assert_eq!(post_val["result"]["status"], "success");

        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn expanded_rpc_methods_and_websocket_work() {
        let dir = std::env::temp_dir().join(format!(
            "xrpl_val_ws_rpc_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.rpc_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.resolved_node_db_path = dir.clone();
        cfg.start_fresh = true;
        let running = crate::ValidatorNode::start(cfg).await.unwrap();
        let rpc_addr = running.handle().rpc_addr().expect("RPC bound");
        let handle = running.handle();

        // 1. Verify newly added JSON-RPC methods
        let ping = handle.call_rpc("ping", json!({})).await.unwrap();
        assert_eq!(ping["status"], "success");

        let state = handle.call_rpc("server_state", json!({})).await.unwrap();
        assert_eq!(state["status"], "success");
        assert_eq!(state["state"]["load_base"], 256);

        let fee = handle.call_rpc("fee", json!({})).await.unwrap();
        assert_eq!(fee["status"], "success");
        assert_eq!(fee["levels"]["reference_level"], "256");
        assert_eq!(fee["drops"]["base_fee"], "10");

        let closed = handle.call_rpc("ledger_closed", json!({})).await.unwrap();
        assert_eq!(closed["ledger_index"], 1);

        let current = handle.call_rpc("ledger_current", json!({})).await.unwrap();
        assert_eq!(current["ledger_current_index"], 2);

        let genesis_addr =
            xrpl_crypto::AccountId::from_base58("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh")
                .unwrap()
                .to_base58();
        let entry = handle
            .call_rpc("ledger_entry", json!({ "account_root": genesis_addr }))
            .await
            .unwrap();
        assert_eq!(entry["status"], "success");
        assert_eq!(entry["node"]["Account"], genesis_addr);

        let objs = handle
            .call_rpc("account_objects", json!({ "account": genesis_addr }))
            .await
            .unwrap();
        assert_eq!(objs["status"], "success");
        assert!(objs["account_objects"].is_array());

        let lines = handle
            .call_rpc("account_lines", json!({ "account": genesis_addr }))
            .await
            .unwrap();
        assert_eq!(lines["status"], "success");
        assert!(lines["lines"].is_array());

        let book = handle
            .call_rpc(
                "book_offers",
                json!({
                    "taker_gets": { "currency": "XRP" },
                    "taker_pays": { "currency": "USD", "issuer": genesis_addr }
                }),
            )
            .await
            .unwrap();
        assert_eq!(book["status"], "success");
        assert!(book["offers"].is_array());

        // 2. Verify RFC 6455 WebSocket upgrade + `ping` + `subscribe` on /ws
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        let mut ws = TcpStream::connect(rpc_addr).await.unwrap();
        let req = "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        ws.write_all(req.as_bytes()).await.unwrap();
        let mut hdr = vec![0u8; 512];
        let n = ws.read(&mut hdr).await.unwrap();
        let hdr_str = std::str::from_utf8(&hdr[..n]).unwrap();
        assert!(hdr_str.starts_with("HTTP/1.1 101 Switching Protocols"));
        assert!(hdr_str.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

        // Send masked text frame: {"id": 7, "command": "ping"}
        let payload = br#"{"id":7,"command":"ping"}"#;
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut frame = vec![0x81u8, 0x80 | (payload.len() as u8)];
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
        ws.write_all(&frame).await.unwrap();
        let (op, resp_bytes) = read_server_ws_frame(&mut ws).await.unwrap();
        assert_eq!(op, 0x01);
        let resp: Value = serde_json::from_slice(&resp_bytes).unwrap();
        assert_eq!(resp["id"], 7);
        assert_eq!(resp["status"], "success");
        assert_eq!(resp["type"], "response");

        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    async fn read_server_ws_frame(stream: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
        let mut head = [0u8; 2];
        stream.read_exact(&mut head).await?;
        let opcode = head[0] & 0x0F;
        let len_byte = head[1] & 0x7F;
        let payload_len = match len_byte {
            0..=125 => usize::from(len_byte),
            126 => {
                let mut ext = [0u8; 2];
                stream.read_exact(&mut ext).await?;
                usize::from(u16::from_be_bytes(ext))
            }
            _ => {
                let mut ext = [0u8; 8];
                stream.read_exact(&mut ext).await?;
                usize::try_from(u64::from_be_bytes(ext)).unwrap()
            }
        };
        let mut payload = vec![0u8; payload_len];
        stream.read_exact(&mut payload).await?;
        Ok((opcode, payload))
    }

    #[tokio::test]
    async fn http_smuggling_and_public_ledger_accounts_are_rejected() {
        let dir = temp_dir("rpc_hardening");
        let ini = "[server]\nport_rpc\n[port_rpc]\nip = 127.0.0.1\nport = 5005\nprotocol = http\nadmin =\n";
        let mut cfg = ValidatorConfig::from_ini_str(ini, &dir).unwrap();
        cfg.rpc_addr.as_mut().unwrap().set_port(0);
        cfg.start_fresh = true;
        let running = ValidatorNode::start(cfg).await.unwrap();
        let addr = running.handle().rpc_addr().unwrap();

        // Transfer-Encoding + Content-Length smuggling -> 501
        let (te_head, _) = raw_http_call(
            addr,
            "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n",
        )
        .await;
        assert!(te_head.starts_with("HTTP/1.1 501"), "head={te_head}");

        // Duplicate Content-Length -> 400
        let (dup_head, _) = raw_http_call(
            addr,
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert!(dup_head.starts_with("HTTP/1.1 400"), "head={dup_head}");

        // Public ledger(accounts: true) -> noPermission
        let payload = r#"{"method":"ledger","params":[{"accounts":true}]}"#;
        let req = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        );
        let (_, body) = raw_http_call(addr, &req).await;
        let resp: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(resp["result"]["error"], "noPermission", "{resp}");

        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ws_read_buf_parses_partial_frames_and_enforces_rfc6455() {
        let payload = b"hello";
        let mask = [0xAA, 0xBB, 0xCC, 0xDD];
        let mut frame = vec![0x81u8, 0x80 | (payload.len() as u8)];
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }

        // Feed byte-by-byte to verify partial buffering
        let mut ws = WsReadBuf::new(Vec::new(), MAX_WS_FRAME_BYTES);
        for &b in &frame[..frame.len() - 1] {
            ws.buf.push(b);
            assert!(ws.try_parse_frame().unwrap().is_none());
        }
        ws.buf.push(*frame.last().unwrap());
        let (op, parsed) = ws.try_parse_frame().unwrap().expect("complete frame");
        assert_eq!(op, 0x01);
        assert_eq!(parsed, payload);
        assert!(ws.buf.is_empty());

        // Unmasked client frame rejected
        let mut unmasked = WsReadBuf::new(vec![0x81, 0x02, b'o', b'k'], MAX_WS_FRAME_BYTES);
        assert!(unmasked.try_parse_frame().is_err());

        // Non-zero RSV bits rejected
        let mut bad_rsv = WsReadBuf::new(vec![0xC1, 0x80, 1, 2, 3, 4], MAX_WS_FRAME_BYTES);
        assert!(bad_rsv.try_parse_frame().is_err());

        // Control frame > 125 bytes rejected
        let mut big_ping = WsReadBuf::new(
            vec![0x89, 0x80 | 126, 0x00, 126, 1, 2, 3, 4],
            MAX_WS_FRAME_BYTES,
        );
        assert!(big_ping.try_parse_frame().is_err());
    }

    #[tokio::test]
    async fn loopback_dns_rebinding_cswsh_and_csrf_guards_work() {
        let dir = temp_dir("rpc_csrf_cswsh");
        let ini = "[server]\nport_rpc\n[port_rpc]\nip = 127.0.0.1\nport = 5005\nprotocol = http\nadmin = 127.0.0.1\n";
        let mut cfg = ValidatorConfig::from_ini_str(ini, &dir).unwrap();
        cfg.rpc_addr.as_mut().unwrap().set_port(0);
        cfg.start_fresh = true;
        let running = ValidatorNode::start(cfg).await.unwrap();
        let addr = running.handle().rpc_addr().unwrap();

        // 1. DNS-rebinding Host header -> 403 Forbidden
        let admin_body = r#"{"method":"consensus_info","params":[{}]}"#;
        let (rebind_head, _) = raw_http_call(
            addr,
            &format!(
                "POST / HTTP/1.1\r\nHost: evil.rebind.attacker.com:5005\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{admin_body}",
                admin_body.len()
            ),
        )
        .await;
        assert!(
            rebind_head.starts_with("HTTP/1.1 403"),
            "head={rebind_head}"
        );

        // 1b. Missing Host header -> 403 Forbidden
        let (nohost_head, _) = raw_http_call(
            addr,
            &format!(
                "POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{admin_body}",
                admin_body.len()
            ),
        )
        .await;
        assert!(
            nohost_head.starts_with("HTTP/1.1 403"),
            "head={nohost_head}"
        );

        // 1c. Duplicate Host / Origin / Content-Type headers -> 400 Bad Request
        let (dup_host, _) = raw_http_call(
            addr,
            &format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: evil.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{admin_body}",
                admin_body.len()
            ),
        )
        .await;
        assert!(dup_host.starts_with("HTTP/1.1 400"), "head={dup_host}");

        let (dup_origin, _) = raw_http_call(
            addr,
            &format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{admin_body}",
                admin_body.len()
            ),
        )
        .await;
        assert!(dup_origin.starts_with("HTTP/1.1 400"), "head={dup_origin}");

        let (dup_ct, _) = raw_http_call(
            addr,
            &format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{admin_body}",
                admin_body.len()
            ),
        )
        .await;
        assert!(dup_ct.starts_with("HTTP/1.1 400"), "head={dup_ct}");

        // 2. Cross-origin simple-POST CSRF (`Content-Type: text/plain`) -> 403 Forbidden
        let (csrf_head, _) = raw_http_call(
            addr,
            &format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{admin_body}",
                admin_body.len()
            ),
        )
        .await;
        assert!(csrf_head.starts_with("HTTP/1.1 403"), "head={csrf_head}");

        // 3. Cross-origin fetch even with application/json downgrades admin -> noPermission
        let (_, xo_resp) = raw_http_call(
            addr,
            &format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{admin_body}",
                admin_body.len()
            ),
        )
        .await;
        let xo_val: Value = serde_json::from_str(&xo_resp).unwrap();
        assert_eq!(xo_val["result"]["error"], "noPermission");

        // 4. Cross-Site WebSocket Hijacking (`Origin: https://evil.example`) -> 403 Forbidden
        let (ws_head, _) = raw_http_call(
            addr,
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await;
        assert!(ws_head.starts_with("HTTP/1.1 403"), "head={ws_head}");

        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn stream_limits_isolate_admin_streams_and_cap_public_per_ip() {
        let limits = StreamLimits::new(8, 4, 2);

        // Single public IPv4 is capped at 2 (< global public cap of 8).
        let pub1: IpAddr = "203.0.113.1".parse().unwrap();
        let p1 = limits.try_acquire(pub1, false).expect("pub1 #1");
        let p2 = limits.try_acquire(pub1, false).expect("pub1 #2");
        assert!(
            limits.try_acquire(pub1, false).is_none(),
            "single public IP must be capped below global public stream limit"
        );

        // IPv6 /64 prefix shares the same per-IP public stream cap.
        let v6a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let v6b: IpAddr = "2001:db8:1:2::2".parse().unwrap();
        let v6c: IpAddr = "2001:db8:1:2::3".parse().unwrap();
        let p3 = limits.try_acquire(v6a, false).expect("v6a #1");
        let p4 = limits.try_acquire(v6b, false).expect("v6b #2");
        assert!(
            limits.try_acquire(v6c, false).is_none(),
            "same IPv6 /64 must share per-IP public stream cap"
        );

        // Exhaust the remaining 4 global public permits from other public IPs.
        let pub2: IpAddr = "203.0.113.2".parse().unwrap();
        let pub3: IpAddr = "203.0.113.3".parse().unwrap();
        let pub4: IpAddr = "203.0.113.4".parse().unwrap();
        let p5 = limits.try_acquire(pub2, false).expect("pub2 #1");
        let p6 = limits.try_acquire(pub2, false).expect("pub2 #2");
        let p7 = limits.try_acquire(pub3, false).expect("pub3 #1");
        let p8 = limits.try_acquire(pub3, false).expect("pub3 #2");
        assert!(
            limits.try_acquire(pub4, false).is_none(),
            "global public stream pool should now be exhausted"
        );

        // Admin streams (SSE /api/events and admin /ws) remain completely isolated.
        let admin_ip: IpAddr = "127.0.0.1".parse().unwrap();
        let a1 = limits.try_acquire(admin_ip, true).expect("admin #1");
        let a2 = limits.try_acquire(admin_ip, true).expect("admin #2");
        let a3 = limits.try_acquire(admin_ip, true).expect("admin #3");
        let a4 = limits.try_acquire(admin_ip, true).expect("admin #4");
        assert!(limits.try_acquire(admin_ip, true).is_none());

        drop((p1, p2, p3, p4, p5, p6, p7, p8, a1, a2, a3, a4));
        assert!(limits.try_acquire(pub1, false).is_some());
    }

    #[tokio::test]
    async fn public_ws_per_ip_cap_enforced_with_503_too_many_streams() {
        let dir = temp_dir("rpc_public_ws_cap");
        // Restrict admin to a non-loopback IP so 127.0.0.1 is treated as a public peer.
        let ini = "[server]\nport_rpc\n[port_rpc]\nip = 127.0.0.1\nport = 5005\nprotocol = http\nadmin = 10.255.255.1\n";
        let mut cfg = ValidatorConfig::from_ini_str(ini, &dir).unwrap();
        cfg.rpc_addr.as_mut().unwrap().set_port(0);
        cfg.start_fresh = true;
        let running = ValidatorNode::start(cfg).await.unwrap();
        let addr = running.handle().rpc_addr().unwrap();

        let ws_req = "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        let mut open_streams = Vec::new();
        for _ in 0..MAX_PUBLIC_STREAMS_PER_IP {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(ws_req.as_bytes()).await.unwrap();
            let mut resp = [0u8; 512];
            let n = s.read(&mut resp).await.unwrap();
            let head = std::str::from_utf8(&resp[..n]).unwrap();
            assert!(
                head.starts_with("HTTP/1.1 101"),
                "expected 101 Switching Protocols, got: {head}"
            );
            open_streams.push(s);
        }

        // Next public WS from the same IP must be rejected with 503 too_many_streams.
        let (head, body) = raw_http_call(addr, ws_req).await;
        assert!(head.starts_with("HTTP/1.1 503"), "head={head}");
        assert!(body.contains("too_many_streams"), "body={body}");

        drop(open_streams);
        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn ws_path_find_generation_invalidates_stale_frames_on_close_and_create() {
        let dir = temp_dir("rpc_ws_pf_gen");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.rpc_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.start_fresh = true;
        let running = ValidatorNode::start(cfg).await.unwrap();
        let handle = running.handle().clone();

        let genesis = crate::ledger_store::genesis_account_id().to_base58();
        let dest_a = xrpl_crypto::AccountId::from_bytes([0x11; 20]).to_base58();
        let dest_b = xrpl_crypto::AccountId::from_bytes([0x22; 20]).to_base58();

        let mut subs = WsSubscriptions::default();
        let mut active_pf: Option<Value> = None;
        let mut pf_gen: u64 = 0;

        // Create subscription A -> generation advances to 1.
        let create_a = serde_json::to_vec(&json!({
            "id": 1,
            "command": "path_find",
            "subcommand": "create",
            "source_account": genesis,
            "destination_account": dest_a,
            "destination_amount": "1000000"
        }))
        .unwrap();
        let resp_a = process_ws_rpc_frame(
            &create_a,
            &handle,
            true,
            &mut subs,
            &mut active_pf,
            &mut pf_gen,
        )
        .await;
        assert_eq!(resp_a["status"], "success");
        assert_eq!(pf_gen, 1);

        // Simulate a delayed/buffered frame from generation 1 in pf_rx.
        let (pf_tx, mut pf_rx) = tokio::sync::mpsc::channel::<(u64, Vec<u8>)>(4);
        pf_tx
            .try_send((pf_gen, br#"{"destination_account":"A"}"#.to_vec()))
            .unwrap();

        // Close A -> generation advances to 2, draining pf_rx drops stale gen-1 frame.
        let prev = pf_gen;
        let close = serde_json::to_vec(&json!({
            "id": 2,
            "command": "path_find",
            "subcommand": "close"
        }))
        .unwrap();
        let resp_close = process_ws_rpc_frame(
            &close,
            &handle,
            true,
            &mut subs,
            &mut active_pf,
            &mut pf_gen,
        )
        .await;
        assert_eq!(resp_close["status"], "success");
        assert_eq!(pf_gen, 2);
        assert_ne!(pf_gen, prev);
        while pf_rx.try_recv().is_ok() {}
        assert!(pf_rx.try_recv().is_err());

        // Create subscription B -> generation advances to 3; a late gen-1 frame must be ignored.
        let create_b = serde_json::to_vec(&json!({
            "id": 3,
            "command": "path_find",
            "subcommand": "create",
            "source_account": genesis,
            "destination_account": dest_b,
            "destination_amount": "2000000"
        }))
        .unwrap();
        let resp_b = process_ws_rpc_frame(
            &create_b,
            &handle,
            true,
            &mut subs,
            &mut active_pf,
            &mut pf_gen,
        )
        .await;
        assert_eq!(resp_b["status"], "success");
        assert_eq!(pf_gen, 3);
        pf_tx
            .try_send((1, br#"{"destination_account":"A"}"#.to_vec()))
            .unwrap();
        let (rx_gen, _) = pf_rx.recv().await.unwrap();
        assert_ne!(
            rx_gen, pf_gen,
            "stale generation-1 frame must not match active generation-3 subscription"
        );

        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn telemetry_http_cache_reuses_within_ttl_and_refreshes_after_ttl() {
        let cache = TelemetryHttpCache::new(TELEMETRY_HTTP_CACHE_TTL);
        let t0 = Instant::now();
        assert!(cache.get_fresh(t0).is_none());

        let snap1 = Arc::new(CachedTelemetry {
            json_bytes: Arc::new(br#"{"seq":1}"#.to_vec()),
            prometheus_bytes: Arc::new(b"seq 1\n".to_vec()),
        });
        cache.store(t0, Arc::clone(&snap1));

        // Within 500ms TTL, the exact same Arc payload is reused.
        let hit_100 = cache
            .get_fresh(t0 + Duration::from_millis(100))
            .expect("cache hit at +100ms");
        assert!(Arc::ptr_eq(&snap1, &hit_100));
        let hit_499 = cache
            .get_fresh(t0 + Duration::from_millis(499))
            .expect("cache hit at +499ms");
        assert!(Arc::ptr_eq(&snap1, &hit_499));

        // At and after 500ms TTL, the entry expires and must be refreshed.
        let t_exp = t0 + Duration::from_millis(500);
        assert!(cache.get_fresh(t_exp).is_none());

        let snap2 = Arc::new(CachedTelemetry {
            json_bytes: Arc::new(br#"{"seq":2}"#.to_vec()),
            prometheus_bytes: Arc::new(b"seq 2\n".to_vec()),
        });
        cache.store(t_exp, Arc::clone(&snap2));
        let hit_new = cache
            .get_fresh(t_exp + Duration::from_millis(50))
            .expect("refreshed cache hit");
        assert!(Arc::ptr_eq(&snap2, &hit_new));
        assert_eq!(&*hit_new.json_bytes, br#"{"seq":2}"#);
        assert_eq!(&*hit_new.prometheus_bytes, b"seq 2\n");
    }

    #[tokio::test]
    async fn telemetry_http_cache_coalesces_concurrent_refreshes() {
        let cache = Arc::new(TelemetryHttpCache::new(TELEMETRY_HTTP_CACHE_TTL));
        let fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let cache = Arc::clone(&cache);
            let fetches = Arc::clone(&fetches);
            tasks.push(tokio::spawn(async move {
                let _guard = cache.lock_refresh().await;
                if let Some(hit) = cache.get_fresh(Instant::now()) {
                    return hit;
                }
                let n = fetches.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(20)).await;
                let body = Arc::new(CachedTelemetry {
                    json_bytes: Arc::new(format!(r#"{{"fetch":{n}}}"#).into_bytes()),
                    prometheus_bytes: Arc::new(format!("fetch {n}\n").into_bytes()),
                });
                cache.store(Instant::now(), Arc::clone(&body));
                body
            }));
        }
        let mut results = Vec::new();
        for task in tasks {
            results.push(task.await.unwrap());
        }
        assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 1);
        for body in &results[1..] {
            assert!(Arc::ptr_eq(&results[0], body));
        }
    }

    #[tokio::test]
    async fn metrics_coalesces_telemetry_fallback_and_telemetry_fails_fast_when_admin_queue_full() {
        use crate::handle::{NodeCommand, PublishedTip, QueuedCommand};
        use tokio::sync::mpsc;

        // Capture a valid TelemetrySnapshot from a brief standalone node.
        let dir = temp_dir("rpc_metrics_coalesce");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.rpc_addr = None;
        cfg.start_fresh = true;
        let running = ValidatorNode::start(cfg).await.unwrap();
        let snap = running.handle().telemetry().await.unwrap();
        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);

        let make_tip = || {
            Arc::new(PublishedTip {
                validated_seq: 0,
                validated_hash: xrpl_crypto::Hash256::ZERO,
                lcl_seq: 0,
                lcl_hash: xrpl_crypto::Hash256::ZERO,
                validated_header: None,
                validated_snapshot: None,
                rules: xrpl_tx_engine::Rules::default(),
                fees: xrpl_tx_engine::FeeSettings::default(),
                durable_seq: 0,
                durable_hash: xrpl_crypto::Hash256::ZERO,
                ledger_closed_envelope: Arc::from([]),
                ledger_header_envelope: None,
                header_raw_hex: None,
                header_meta_json: None,
                tx_store: Arc::new(xrpl_nodestore::MemoryNodeStore::new()),
                recent_validated: Arc::from([]),
                recent_snapshots: Arc::from([]),
                network_id: None,
                complete_ledgers: Arc::from("empty"),
                validated_txn_count: None,
            })
        };

        // Build a ValidatorHandle with watch telemetry = None and a capacity-1 admin queue.
        let (cmd_tx, _cmd_rx) = mpsc::channel::<QueuedCommand>(1);
        let (admin_cmd_tx, mut admin_cmd_rx) = mpsc::channel::<QueuedCommand>(1);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (_telemetry_tx, telemetry_rx) = watch::channel::<Option<Arc<CachedTelemetry>>>(None);
        let ws_streams = crate::handle::WsBroadcastChannels::new();
        let (_tip_tx, tip_rx) = watch::channel(make_tip());
        let handle = ValidatorHandle::new(
            cmd_tx,
            admin_cmd_tx.clone(),
            shutdown_tx.clone(),
            telemetry_rx,
            ws_streams,
            tip_rx,
            Arc::new(RpcRuntimeMetrics::default()),
            Arc::new(history::RecentTxCache::default()),
            "127.0.0.1:0".parse().unwrap(),
            xrpl_crypto::NodePublicKey::from_bytes([0x02; 33]).unwrap(),
            None,
        );

        let (addr, server_task) = spawn_rpc_server(
            "127.0.0.1:0".parse().unwrap(),
            &["127.0.0.1".to_owned()],
            handle.clone(),
            shutdown_rx,
        )
        .await
        .unwrap();

        let fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fetches_bg = Arc::clone(&fetches);
        let snap_bg = snap.clone();
        let responder = tokio::spawn(async move {
            while let Some(q) = admin_cmd_rx.recv().await {
                if let NodeCommand::Telemetry(reply) = q.cmd {
                    fetches_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    let _ = reply.send(snap_bg.clone());
                }
            }
            admin_cmd_rx
        });

        // 1. Concurrent GET /metrics requests coalesce into a single NodeCommand::Telemetry.
        let mut reqs = Vec::new();
        for _ in 0..6 {
            reqs.push(tokio::spawn(async move {
                raw_http_call(
                    addr,
                    "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                )
                .await
            }));
        }
        let mut bodies = Vec::new();
        for r in reqs {
            let (head, body) = r.await.unwrap();
            assert!(head.starts_with("HTTP/1.1 200"), "head={head}");
            bodies.push(body);
        }
        assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 1);
        for body in &bodies[1..] {
            assert_eq!(body, &bodies[0]);
        }

        // Stop the responder and keep the receiver alive so we can saturate admin_cmd_tx.
        let _ = shutdown_tx.send(true);
        let _ = server_task.await;
        responder.abort();
        let _ = responder.await;

        // 2. When admin_cmd_tx is full, handle.telemetry() fails fast with tooBusy.
        let (full_tx, _full_rx) = mpsc::channel::<QueuedCommand>(1);
        let (dummy_tx, _dummy_rx) = tokio::sync::oneshot::channel();
        full_tx
            .try_send(QueuedCommand {
                enqueued_at: Instant::now(),
                cmd: NodeCommand::Telemetry(dummy_tx),
            })
            .unwrap();
        let (_t2_tx, t2_rx) = watch::channel::<Option<Arc<CachedTelemetry>>>(None);
        let ws2 = crate::handle::WsBroadcastChannels::new();
        let (c2_tx, _c2_rx) = mpsc::channel::<QueuedCommand>(1);
        let (s2_tx, _s2_rx) = watch::channel(false);
        let (_tip2_tx, tip2_rx) = watch::channel(make_tip());
        let full_handle = ValidatorHandle::new(
            c2_tx,
            full_tx,
            s2_tx,
            t2_rx,
            ws2,
            tip2_rx,
            Arc::new(RpcRuntimeMetrics::default()),
            Arc::new(history::RecentTxCache::default()),
            "127.0.0.1:0".parse().unwrap(),
            xrpl_crypto::NodePublicKey::from_bytes([0x02; 33]).unwrap(),
            None,
        );
        let err = full_handle
            .telemetry()
            .await
            .expect_err("saturated admin_cmd_tx must fail fast");
        assert_eq!(err.error, "tooBusy");
    }

    #[tokio::test]
    async fn sec_fetch_site_downgrades_cross_site_get_admin_and_rejects_duplicates() {
        let dir = temp_dir("rpc_sec_fetch_site");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.rpc_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.rpc_admin = vec!["127.0.0.1".to_owned()];
        cfg.start_fresh = true;

        let running = ValidatorNode::start(cfg).await.unwrap();
        let addr = running.handle().rpc_addr().unwrap();

        // Cross-site GET without Origin must be denied admin access on /api/events and /api/telemetry?live=1.
        for req in [
            "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n",
            "GET /api/telemetry?live=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n",
            "GET /api/telemetry?live=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nSec-Fetch-Site: same-site\r\nConnection: close\r\n\r\n",
        ] {
            let (head, body) = raw_http_call(addr, req).await;
            assert!(head.starts_with("HTTP/1.1 403"), "head={head} body={body}");
        }

        // Duplicate Sec-Fetch-Site must be rejected with 400 Bad Request.
        let (head, _) = raw_http_call(
            addr,
            "GET /api/telemetry HTTP/1.1\r\nHost: 127.0.0.1\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 400"), "head={head}");

        // Same-origin, none, and omitted (CLI/scraper) requests retain admin access.
        for req in [
            "GET /api/telemetry?live=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nSec-Fetch-Site: Same-Origin\r\nConnection: close\r\n\r\n",
            "GET /api/telemetry?live=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nSec-Fetch-Site: NONE\r\nConnection: close\r\n\r\n",
            "GET /api/telemetry?live=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        ] {
            let (head, body) = raw_http_call(addr, req).await;
            assert!(head.starts_with("HTTP/1.1 200"), "head={head} body={body}");
        }

        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn websocket_proposed_tx_subscription_is_lazy_and_releases_on_unsubscribe() {
        let dir = temp_dir("rpc_ws_lazy_proposed");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.rpc_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.rpc_admin = vec!["127.0.0.1".to_owned()];
        cfg.start_fresh = true;

        let running = ValidatorNode::start(cfg).await.unwrap();
        let handle = running.handle();
        let addr = handle.rpc_addr().unwrap();

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let upgrade = "GET / HTTP/1.1\r\n\
Host: 127.0.0.1\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
Sec-WebSocket-Version: 13\r\n\r\n";
        stream.write_all(upgrade.as_bytes()).await.unwrap();
        let mut hdr = vec![0u8; 512];
        let n = stream.read(&mut hdr).await.unwrap();
        assert!(std::str::from_utf8(&hdr[..n])
            .unwrap()
            .contains("101 Switching Protocols"));

        // Connected WebSocket without subscribing to `transactions_proposed` must not create a receiver.
        assert_eq!(handle.proposed_tx_receiver_count(), 0);

        let encode_masked_text = |msg: &str| -> Vec<u8> {
            let payload = msg.as_bytes();
            let mask = [0x12u8, 0x34, 0x56, 0x78];
            let mut frame = Vec::with_capacity(payload.len() + 10);
            frame.push(0x81);
            if payload.len() < 126 {
                frame.push(0x80 | payload.len() as u8);
            } else {
                frame.push(0x80 | 126);
                frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            }
            frame.extend_from_slice(&mask);
            for (i, &b) in payload.iter().enumerate() {
                frame.push(b ^ mask[i % 4]);
            }
            frame
        };

        // Subscribe to `transactions_proposed` -> receiver count becomes 1.
        let sub_frame = encode_masked_text(
            r#"{"id":1,"command":"subscribe","streams":["transactions_proposed"]}"#,
        );
        stream.write_all(&sub_frame).await.unwrap();
        let (op, body) = read_server_ws_frame(&mut stream).await.unwrap();
        assert_eq!(op, 0x01);
        let resp: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(resp["status"], "success");
        assert_eq!(handle.proposed_tx_receiver_count(), 1);

        // Unsubscribe -> receiver is dropped back to 0.
        let unsub_frame = encode_masked_text(
            r#"{"id":2,"command":"unsubscribe","streams":["transactions_proposed"]}"#,
        );
        stream.write_all(&unsub_frame).await.unwrap();
        let (op, body) = read_server_ws_frame(&mut stream).await.unwrap();
        assert_eq!(op, 0x01);
        let resp: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(resp["status"], "success");
        assert_eq!(handle.proposed_tx_receiver_count(), 0);

        drop(stream);
        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn public_json_rpc_rejects_dom_expansion_before_parse_while_preserving_admin() {
        // 1. Unit-level pre-parse scanner checks: nesting depth, token count, size, and string escapes.
        let deep_nested = format!(
            "{}{}",
            "[".repeat(MAX_PUBLIC_JSON_DEPTH + 1),
            "]".repeat(MAX_PUBLIC_JSON_DEPTH + 1)
        );
        assert!(validate_public_json_limits(deep_nested.as_bytes()).is_err());

        let wide_array = format!("[{}]", vec!["0"; MAX_PUBLIC_JSON_TOKENS + 2].join(","));
        assert!(validate_public_json_limits(wide_array.as_bytes()).is_err());

        let oversized = vec![b' '; MAX_PUBLIC_RPC_BODY_BYTES + 1];
        assert!(validate_public_json_limits(&oversized).is_err());

        // Legitimate public request with quoted brackets/commas inside string values passes.
        let benign =
            br#"{"method":"server_info","params":[{"memo":"[[[[[[[[[[[[[[[[[[[[[[[[,:"}]}"#;
        assert!(validate_public_json_limits(benign).is_ok());

        // 2. Live HTTP server with empty admin allowlist (public client) rejects deep/wide/oversized
        //    payloads cleanly with 400 / 413 before DOM expansion.
        let dir = temp_dir("rpc_public_dom_gate");
        let mut cfg = ValidatorConfig::default_for_standalone();
        cfg.resolved_node_db_path = dir.clone();
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.rpc_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.rpc_admin = Vec::new();
        cfg.start_fresh = true;
        let running = ValidatorNode::start(cfg).await.unwrap();
        let addr = running.handle().rpc_addr().unwrap();

        let post_req = |body: &str| {
            format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
        };

        let (deep_hdr, deep_body) = raw_http_call(addr, &post_req(&deep_nested)).await;
        assert!(
            deep_hdr.starts_with("HTTP/1.1 400 "),
            "expected 400 for deeply nested public JSON, got: {deep_hdr}"
        );
        let deep_val: Value = serde_json::from_str(&deep_body).unwrap();
        assert_eq!(deep_val["result"]["error"], "badSyntax");

        let (wide_hdr, wide_body) = raw_http_call(addr, &post_req(&wide_array)).await;
        assert!(
            wide_hdr.starts_with("HTTP/1.1 400 "),
            "expected 400 for wide public JSON array, got: {wide_hdr}"
        );
        let wide_val: Value = serde_json::from_str(&wide_body).unwrap();
        assert_eq!(wide_val["result"]["error"], "badSyntax");

        let huge_body = format!(
            "{{\"method\":\"server_info\",\"pad\":\"{}\"}}",
            "a".repeat(MAX_PUBLIC_RPC_BODY_BYTES + 64)
        );
        let (huge_hdr, _) = raw_http_call(addr, &post_req(&huge_body)).await;
        assert!(
            huge_hdr.starts_with("HTTP/1.1 413 "),
            "expected 413 for oversized public JSON body, got: {huge_hdr}"
        );

        // Normal public RPC still succeeds.
        let (ok_hdr, ok_body) = raw_http_call(addr, &post_req(r#"{"method":"server_info"}"#)).await;
        assert!(
            ok_hdr.starts_with("HTTP/1.1 200 "),
            "expected 200 for normal public RPC, got: {ok_hdr}"
        );
        let ok_val: Value = serde_json::from_str(&ok_body).unwrap();
        assert_eq!(ok_val["result"]["status"], "success");

        // Public WS frame with deep nesting is rejected with badSyntax before DOM expansion.
        let mut subs = WsSubscriptions::default();
        let mut pf = None;
        let mut pf_gen = 0;
        let ws_resp = process_ws_rpc_frame(
            deep_nested.as_bytes(),
            &running.handle(),
            false,
            &mut subs,
            &mut pf,
            &mut pf_gen,
        )
        .await;
        assert_eq!(ws_resp["error"], "badSyntax");

        // Subscribe to ledger, validations, transactions, consensus, and verify typed AccountId + cap.
        let genesis_acct = crate::ledger_store::genesis_account_id();
        let sub_req = serde_json::to_vec(&json!({
            "id": 7,
            "command": "subscribe",
            "streams": ["ledger", "validations", "transactions", "consensus"],
            "accounts": [genesis_acct.to_base58()],
        }))
        .unwrap();
        let sub_resp = process_ws_rpc_frame(
            &sub_req,
            &running.handle(),
            false,
            &mut subs,
            &mut pf,
            &mut pf_gen,
        )
        .await;
        assert_eq!(sub_resp["status"], "success");
        assert!(subs.ledger && subs.validations && subs.transactions && subs.consensus);
        assert!(subs.accounts.contains(&genesis_acct));

        // Malformed account string is rejected with actMalformed (prevents substring false positives).
        let bad_acct_req = serde_json::to_vec(&json!({
            "id": 8,
            "command": "subscribe",
            "accounts": ["r"],
        }))
        .unwrap();
        let bad_acct_resp = process_ws_rpc_frame(
            &bad_acct_req,
            &running.handle(),
            false,
            &mut subs,
            &mut pf,
            &mut pf_gen,
        )
        .await;
        assert_eq!(bad_acct_resp["error"], "actMalformed");

        // Exceeding MAX_WS_SUBSCRIBED_ACCOUNTS with valid checksummed AccountIds fails with invalidParams.
        let too_many: Vec<String> = (1..=(MAX_WS_SUBSCRIBED_ACCOUNTS + 1))
            .map(|i| {
                let mut b = [0u8; 20];
                b[19] = i as u8;
                xrpl_crypto::AccountId::from_bytes(b).to_base58()
            })
            .collect();
        let cap_req = serde_json::to_vec(&json!({
            "id": 9,
            "command": "subscribe",
            "accounts": too_many,
        }))
        .unwrap();
        let cap_resp = process_ws_rpc_frame(
            &cap_req,
            &running.handle(),
            false,
            &mut subs,
            &mut pf,
            &mut pf_gen,
        )
        .await;
        assert_eq!(cap_resp["error"], "invalidParams");

        // Non-array accounts in unsubscribe must fail atomically without clearing subs.ledger.
        let bad_unsub_req = serde_json::to_vec(&json!({
            "id": 10,
            "command": "unsubscribe",
            "streams": ["ledger"],
            "accounts": "not-an-array",
        }))
        .unwrap();
        let bad_unsub_resp = process_ws_rpc_frame(
            &bad_unsub_req,
            &running.handle(),
            false,
            &mut subs,
            &mut pf,
            &mut pf_gen,
        )
        .await;
        assert_eq!(bad_unsub_resp["error"], "invalidParams");
        assert!(subs.ledger, "failed unsubscribe must not mutate streams");
        assert!(subs.accounts.contains(&genesis_acct));

        // Secondary WS streams: server, manifests, accounts_proposed, and books (with `both: true`).
        let secondary_sub = serde_json::to_vec(&json!({
            "id": 11,
            "command": "subscribe",
            "streams": ["server", "manifests"],
            "accounts_proposed": [genesis_acct.to_base58()],
            "books": [{
                "taker_gets": {"currency": "XRP"},
                "taker_pays": {"currency": "USD", "issuer": genesis_acct.to_base58()},
                "both": true
            }]
        }))
        .unwrap();
        let sec_resp = process_ws_rpc_frame(
            &secondary_sub,
            &running.handle(),
            false,
            &mut subs,
            &mut pf,
            &mut pf_gen,
        )
        .await;
        assert_eq!(sec_resp["status"], "success");
        assert!(subs.server && subs.manifests);
        assert!(subs.accounts_proposed.contains(&genesis_acct));
        assert_eq!(subs.books.len(), 2);

        // Admin-only dev RPCs (wallet_propose & sign_for) must be rejected for non-admin clients.
        let wp_pub = process_json_rpc_request(
            br#"{"method":"wallet_propose","params":[{}]}"#,
            &running.handle(),
            false,
        )
        .await;
        assert_eq!(wp_pub["result"]["error"], "noPermission");
        let sf_pub = process_json_rpc_request(
            br#"{"method":"sign_for","params":[{}]}"#,
            &running.handle(),
            false,
        )
        .await;
        assert_eq!(sf_pub["result"]["error"], "noPermission");

        // Admin wallet_propose (ed25519) + sign_for produce verifiable multi-signed tx_blob.
        let wp_admin = process_json_rpc_request(
            br#"{"method":"wallet_propose","params":[{"key_type":"ed25519"}]}"#,
            &running.handle(),
            true,
        )
        .await;
        assert_eq!(wp_admin["result"]["status"], "success");
        assert_eq!(wp_admin["result"]["key_type"], "ed25519");
        let signer_acct = wp_admin["result"]["account_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let signer_seed = wp_admin["result"]["master_seed"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(signer_seed.starts_with("sEd"));

        let sign_for_body = serde_json::to_vec(&json!({
            "method": "sign_for",
            "params": [{
                "account": signer_acct,
                "seed": signer_seed,
                "tx_json": {
                    "TransactionType": "AccountSet",
                    "Account": genesis_acct.to_base58(),
                    "Fee": "24",
                    "Sequence": 1,
                    "SigningPubKey": ""
                }
            }]
        }))
        .unwrap();
        let sf_admin = process_json_rpc_request(&sign_for_body, &running.handle(), true).await;
        assert_eq!(sf_admin["result"]["status"], "success");
        assert!(sf_admin["result"]["tx_blob"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
        assert_eq!(
            sf_admin["result"]["tx_json"]["Signers"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // Admin RPC is NOT blocked by the public body/token cap.
        let admin_wide_req = format!(
            r#"{{"method":"server_info","params":[{{"items":[{}]}}]}}"#,
            vec!["0"; MAX_PUBLIC_JSON_TOKENS + 2].join(",")
        );
        let admin_resp =
            process_json_rpc_request(admin_wide_req.as_bytes(), &running.handle(), true).await;
        assert_eq!(admin_resp["result"]["status"], "success");

        running.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }
}
