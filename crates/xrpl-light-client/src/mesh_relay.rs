//! Built-in `--join-mesh` public relay server for `challenger-light`.
//!
//! Serves public XRPL JSON-RPC (`POST /`, `POST /rpc`), WebSocket JSON-RPC with
//! live `ledgerClosed` stream subscriptions (`GET /rpc`), health telemetry
//! (`GET /health`), and readiness probes (`GET /ready`) directly from the light
//! client's already-running [`ClientState`] (zero duplicate P2P connections).
//!
//! When `--mesh-url https://...` is provided, also runs a non-fatal 60-second
//! registration heartbeat against `https://challenger.lukejudges.com/api/mesh/register`.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, options, post};
use axum::Router;
use serde_json::{json, Value};
use tokio::sync::{broadcast, watch, Semaphore};
use tracing::{debug, info, warn};

use crate::wallet_ws::{
    self, dispatch_wallet_command, handle_ws_subscribe, handle_ws_unsubscribe, wrap_ws_response,
    ws_error_frame, LedgerClosedEvent,
};
use crate::ClientState;

/// Default bind address for `--join-mesh` (`--mesh-listen`).
pub const DEFAULT_MESH_LISTEN: &str = "0.0.0.0:8080";

/// Public mesh registry endpoint for automatic relay heartbeats.
pub const MESH_REGISTER_URL: &str = "https://challenger.lukejudges.com/api/mesh/register";

/// Interval between mesh registry heartbeats.
const MESH_REGISTER_INTERVAL: Duration = Duration::from_secs(60);

/// Timeout for a single mesh registration HTTP POST (allows cross-region truth probe).
const MESH_REGISTER_TIMEOUT: Duration = Duration::from_secs(10);

/// Short startup grace delay before first registration POST so TLS certs & peers settle.
const MESH_REGISTER_INITIAL_DELAY: Duration = Duration::from_secs(10);

/// Maximum response bytes accepted from the mesh registry.
const MAX_MESH_REGISTER_RESP_BYTES: usize = 64 * 1024;

/// Maximum total concurrent mesh WebSocket clients.
pub const MAX_MESH_CLIENTS: usize = 1000;

/// Maximum concurrent mesh WebSocket clients from a single IP address.
pub const MAX_MESH_CLIENTS_PER_IP: usize = 64;

/// Maximum concurrent HTTP POST RPC requests on the mesh server.
const MAX_MESH_HTTP_INFLIGHT: usize = 128;

/// Maximum incoming mesh message / body size (256 KiB).
const MAX_MESH_MESSAGE_BYTES: usize = 256 * 1024;

/// Periodic WebSocket ping interval.
const WS_PING_INTERVAL: Duration = Duration::from_secs(30);

/// Idle timeout before closing an unresponsive mesh WebSocket client.
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// Maximum wall-clock time allowed for a single WebSocket send.
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum wall-clock time allowed for a single mesh RPC command.
const WS_CMD_TIMEOUT: Duration = Duration::from_secs(20);

/// Per-connection sliding window for mesh WebSocket command rate limiting.
const WS_CMD_RATE_WINDOW: Duration = Duration::from_secs(10);

/// Maximum commands accepted per WebSocket connection within [`WS_CMD_RATE_WINDOW`].
const WS_CMD_RATE_MAX: usize = 120;

/// Maximum malformed WebSocket frames (oversized, invalid JSON, binary) before closing.
const WS_MAX_BAD_FRAMES: usize = 10;

/// CLI configuration for `--join-mesh` relay serving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshConfig {
    /// Whether `--join-mesh` is enabled.
    pub enabled: bool,
    /// Bind address for the public mesh relay server (default `0.0.0.0:8080`).
    pub listen: SocketAddr,
    /// Optional public HTTPS origin (`https://...`) to auto-register every 60s.
    pub public_url: Option<String>,
    /// Optional region tag (e.g. `eu-central`, `us-east`, `apac`, `gcc`).
    pub region: Option<String>,
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: DEFAULT_MESH_LISTEN
                .parse()
                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 8080))),
            public_url: None,
            region: None,
        }
    }
}

/// Bounded ring buffer capacity for RPC latency percentile tracking.
const LATENCY_RING_CAP: usize = 256;

#[derive(Debug, Default)]
struct LatencyRing {
    samples: VecDeque<u64>,
}

impl LatencyRing {
    fn push(&mut self, ms: u64) {
        if self.samples.len() >= LATENCY_RING_CAP {
            self.samples.pop_front();
        }
        self.samples.push_back(ms);
    }

    fn percentiles(&self) -> (u64, u64) {
        if self.samples.is_empty() {
            return (0, 0);
        }
        let mut sorted: Vec<u64> = self.samples.iter().copied().collect();
        sorted.sort_unstable();
        let n = sorted.len();
        let p50_idx = (n.saturating_sub(1)) * 50 / 100;
        let p95_idx = (n.saturating_sub(1)) * 95 / 100;
        (sorted[p50_idx], sorted[p95_idx])
    }
}

/// Snapshot of live mesh relay performance telemetry for TUI rendering and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshRelaySnapshot {
    pub serving: bool,
    pub listen_addr: SocketAddr,
    pub public_url: Option<String>,
    pub region: Option<String>,
    pub clients: usize,
    pub max_clients: usize,
    pub rpc_total: u64,
    pub rpc_errors: u64,
    pub proofs_served: u64,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub last_reg_ok: Option<bool>,
    pub last_reg_secs_ago: Option<u64>,
}

/// Shared live telemetry for the mesh relay (read by `/health` and the TUI).
#[derive(Debug)]
pub struct MeshMetrics {
    pub serving: AtomicBool,
    listen: StdMutex<SocketAddr>,
    configured_listen: SocketAddr,
    configured_public_url: Option<String>,
    public_url: StdMutex<Option<String>>,
    pub region: Option<String>,
    pub active_clients: AtomicUsize,
    pub max_clients: usize,
    pub proofs_served: AtomicU64,
    pub rpc_total: AtomicU64,
    pub rpc_ok: AtomicU64,
    pub rpc_errors: AtomicU64,
    pub registrations_ok: AtomicU64,
    last_reg: StdMutex<Option<(bool, Instant)>>,
    rpc_latencies: StdMutex<LatencyRing>,
}

impl MeshMetrics {
    pub fn from_config(cfg: &MeshConfig) -> Self {
        Self {
            serving: AtomicBool::new(false),
            listen: StdMutex::new(cfg.listen),
            configured_listen: cfg.listen,
            configured_public_url: cfg.public_url.clone(),
            public_url: StdMutex::new(cfg.public_url.clone()),
            region: cfg.region.clone(),
            active_clients: AtomicUsize::new(0),
            max_clients: MAX_MESH_CLIENTS,
            proofs_served: AtomicU64::new(0),
            rpc_total: AtomicU64::new(0),
            rpc_ok: AtomicU64::new(0),
            rpc_errors: AtomicU64::new(0),
            registrations_ok: AtomicU64::new(0),
            last_reg: StdMutex::new(None),
            rpc_latencies: StdMutex::new(LatencyRing::default()),
        }
    }

    pub fn is_serving(&self) -> bool {
        self.serving.load(Ordering::Acquire)
    }

    pub fn listen_addr(&self) -> SocketAddr {
        *self
            .listen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn set_bound_addr(&self, addr: SocketAddr) {
        let mut guard = self
            .listen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = addr;
    }

    pub fn reset_bound_addr(&self) {
        self.set_bound_addr(self.configured_listen);
    }

    pub fn set_public_url(&self, url: Option<String>) {
        let mut guard = self
            .public_url
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = url;
    }

    pub fn reset_public_url(&self) {
        self.set_public_url(self.configured_public_url.clone());
    }

    pub fn current_public_url(&self) -> Option<String> {
        self.public_url
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn record_rpc(&self, method: &str, is_ok: bool, latency_ms: u64) {
        self.rpc_total.fetch_add(1, Ordering::Relaxed);
        if is_ok {
            self.rpc_ok.fetch_add(1, Ordering::Relaxed);
            if is_proof_method(method) {
                self.proofs_served.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            self.rpc_errors.fetch_add(1, Ordering::Relaxed);
        }
        let mut ring = self
            .rpc_latencies
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ring.push(latency_ms);
    }

    pub fn record_registration(&self, ok: bool) {
        if ok {
            self.registrations_ok.fetch_add(1, Ordering::Relaxed);
        }
        let mut guard = self
            .last_reg
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some((ok, Instant::now()));
    }

    pub fn clear_registration(&self) {
        let mut guard = self
            .last_reg
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = None;
    }

    pub fn snapshot(&self) -> MeshRelaySnapshot {
        let (p50_ms, p95_ms) = {
            let ring = self
                .rpc_latencies
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            ring.percentiles()
        };
        let (last_reg_ok, last_reg_secs_ago) = {
            let guard = self
                .last_reg
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match *guard {
                Some((ok, when)) => (Some(ok), Some(when.elapsed().as_secs())),
                None => (None, None),
            }
        };
        MeshRelaySnapshot {
            serving: self.is_serving(),
            listen_addr: self.listen_addr(),
            public_url: self.current_public_url(),
            region: self.region.clone(),
            clients: self.active_clients.load(Ordering::Relaxed),
            max_clients: self.max_clients,
            rpc_total: self.rpc_total.load(Ordering::Relaxed),
            rpc_errors: self.rpc_errors.load(Ordering::Relaxed),
            proofs_served: self.proofs_served.load(Ordering::Relaxed),
            p50_ms,
            p95_ms,
            last_reg_ok,
            last_reg_secs_ago,
        }
    }
}

fn is_proof_method(method: &str) -> bool {
    matches!(
        method,
        "account_info"
            | "account_objects"
            | "account_lines"
            | "ledger_entry"
            | "tx"
            | "fee"
            | "verify_witness"
    )
}

fn is_mesh_local_only_method(method: &str) -> bool {
    matches!(method, "tx_set" | "verify_witness")
}

fn mesh_local_only_error(method: &str) -> Value {
    json!({
        "status": "error",
        "error": "noPermission",
        "error_message": format!(
            "method '{method}' is local-only (available on local JSON-RPC and --wallet-ws, not public --join-mesh relays)"
        ),
    })
}

/// Per-IP + global concurrency limiter for mesh WebSocket clients.
#[derive(Debug)]
struct ClientLimiter {
    metrics: Arc<MeshMetrics>,
    per_ip: StdMutex<HashMap<IpAddr, usize>>,
    max_per_ip: usize,
}

impl ClientLimiter {
    fn new(metrics: Arc<MeshMetrics>, max_per_ip: usize) -> Self {
        Self {
            metrics,
            per_ip: StdMutex::new(HashMap::new()),
            max_per_ip,
        }
    }

    fn try_acquire(self: &Arc<Self>, ip: Option<IpAddr>) -> Option<MeshClientGuard> {
        // Atomically claim a global slot without exceeding max_clients.
        loop {
            let cur = self.metrics.active_clients.load(Ordering::Relaxed);
            if cur >= self.metrics.max_clients {
                return None;
            }
            if self
                .metrics
                .active_clients
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                break;
            }
        }

        if let Some(addr) = ip {
            let mut map = self
                .per_ip
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let count = map.entry(addr).or_insert(0);
            if *count >= self.max_per_ip {
                self.metrics.active_clients.fetch_sub(1, Ordering::AcqRel);
                return None;
            }
            *count += 1;
        }

        Some(MeshClientGuard {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

/// RAII guard that releases both global and per-IP mesh WebSocket slots on drop.
struct MeshClientGuard {
    limiter: Arc<ClientLimiter>,
    ip: Option<IpAddr>,
}

impl Drop for MeshClientGuard {
    fn drop(&mut self) {
        self.limiter
            .metrics
            .active_clients
            .fetch_sub(1, Ordering::AcqRel);
        if let Some(addr) = self.ip {
            let mut map = self
                .limiter
                .per_ip
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(count) = map.get_mut(&addr) {
                if *count <= 1 {
                    map.remove(&addr);
                } else {
                    *count -= 1;
                }
            }
        }
    }
}

#[derive(Clone)]
struct MeshRelayState {
    client: Arc<ClientState>,
    metrics: Arc<MeshMetrics>,
    limiter: Arc<ClientLimiter>,
    http_limit: Arc<Semaphore>,
    shutdown_rx: watch::Receiver<bool>,
}

/// Builds the axum `Router` for the public `--join-mesh` relay server.
pub(crate) fn build_mesh_router(
    client: Arc<ClientState>,
    metrics: Arc<MeshMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> Router {
    let limiter = Arc::new(ClientLimiter::new(
        Arc::clone(&metrics),
        MAX_MESH_CLIENTS_PER_IP,
    ));
    let relay_state = MeshRelayState {
        client,
        metrics,
        limiter,
        http_limit: Arc::new(Semaphore::new(MAX_MESH_HTTP_INFLIGHT)),
        shutdown_rx,
    };

    Router::new()
        .route("/health", get(mesh_health_handler).options(cors_preflight))
        .route("/ready", get(mesh_ready_handler).options(cors_preflight))
        .route(
            "/rpc",
            get(mesh_ws_upgrade_handler)
                .post(mesh_http_rpc_handler)
                .options(cors_preflight),
        )
        .route("/", post(mesh_http_rpc_handler).options(cors_preflight))
        .route("/ws", get(mesh_ws_upgrade_handler))
        .route("/options", options(cors_preflight))
        .layer(DefaultBodyLimit::max(MAX_MESH_MESSAGE_BYTES))
        .with_state(relay_state)
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|&v| v).await;
}

struct ActiveMeshRelay {
    bound_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    server_task: tokio::task::JoinHandle<()>,
    reg_task: Option<tokio::task::JoinHandle<()>>,
}

/// Thread-safe runtime controller for starting and stopping the built-in
/// public Mesh Relay server (used by both `--join-mesh` CLI and TUI `r`).
pub struct MeshRelayController {
    config: MeshConfig,
    callsign: String,
    metrics: Arc<MeshMetrics>,
    active: tokio::sync::Mutex<Option<ActiveMeshRelay>>,
}

impl MeshRelayController {
    pub fn new(config: MeshConfig, callsign: String, metrics: Arc<MeshMetrics>) -> Self {
        Self {
            config,
            callsign,
            metrics,
            active: tokio::sync::Mutex::new(None),
        }
    }

    /// Starts the built-in Mesh Relay server (and optional 60s registration heartbeat).
    /// Idempotent: if already running, returns the currently bound address.
    pub async fn start(&self, client: Arc<ClientState>) -> Result<SocketAddr, String> {
        let mut guard = self.active.lock().await;
        if let Some(ref running) = *guard {
            return Ok(running.bound_addr);
        }

        let listen_addr = self.config.listen;
        let listener = tokio::net::TcpListener::bind(listen_addr)
            .await
            .map_err(|e| format!("failed to bind {listen_addr}: {e}"))?;
        let bound_addr = listener.local_addr().unwrap_or(listen_addr);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let router = build_mesh_router(
            Arc::clone(&client),
            Arc::clone(&self.metrics),
            shutdown_rx.clone(),
        );

        let mut server_shutdown = shutdown_rx.clone();
        let server_metrics = Arc::clone(&self.metrics);
        let server_task = tokio::spawn(async move {
            let serve_res = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                wait_for_shutdown(&mut server_shutdown).await;
            })
            .await;
            server_metrics.serving.store(false, Ordering::Release);
            if let Err(e) = serve_res {
                warn!(error = %e, "mesh relay server exited with error");
            }
        });

        let reg_task = if let Some(public_url) = self.config.public_url.clone() {
            let trimmed = public_url.trim().to_owned();
            if is_valid_mesh_https_url(&trimmed) {
                let region = self.config.region.clone();
                let callsign = self.callsign.clone();
                let reg_metrics = Arc::clone(&self.metrics);
                let reg_shutdown = shutdown_rx.clone();
                Some(tokio::spawn(run_mesh_registration_loop(
                    trimmed,
                    region,
                    callsign,
                    reg_metrics,
                    reg_shutdown,
                )))
            } else {
                warn!(
                    mesh_url = %trimmed,
                    "ignoring --mesh-url because it does not start with https://"
                );
                None
            }
        } else if cfg!(not(test)) && std::env::var_os("CHALLENGER_NO_AUTO_TUNNEL").is_none() {
            let region = self.config.region.clone();
            let callsign = self.callsign.clone();
            let reg_metrics = Arc::clone(&self.metrics);
            let reg_shutdown = shutdown_rx.clone();
            Some(tokio::spawn(run_auto_quick_tunnel_and_register(
                bound_addr.port(),
                region,
                callsign,
                reg_metrics,
                reg_shutdown,
            )))
        } else {
            None
        };

        self.metrics.set_bound_addr(bound_addr);
        self.metrics.serving.store(true, Ordering::Release);
        *guard = Some(ActiveMeshRelay {
            bound_addr,
            shutdown_tx,
            server_task,
            reg_task,
        });

        info!(
            listen = %bound_addr,
            mesh_url = self.config.public_url.as_deref().unwrap_or("(unregistered)"),
            region = self.config.region.as_deref().unwrap_or("auto"),
            "mesh relay server listening"
        );

        Ok(bound_addr)
    }

    /// Gracefully stops the Mesh Relay server and registration heartbeat task,
    /// waiting for the listener socket to close and release the port.
    /// Returns `true` if a running server was stopped, `false` if already stopped.
    pub async fn stop(&self) -> bool {
        let mut guard = self.active.lock().await;
        let Some(active) = guard.take() else {
            return false;
        };

        let _ = active.shutdown_tx.send(true);

        if let Some(mut reg_task) = active.reg_task {
            if tokio::time::timeout(Duration::from_millis(200), &mut reg_task)
                .await
                .is_err()
            {
                reg_task.abort();
                let _ = reg_task.await;
            }
        }

        let mut server_task = active.server_task;
        if tokio::time::timeout(Duration::from_secs(2), &mut server_task)
            .await
            .is_err()
        {
            server_task.abort();
            let _ = server_task.await;
        }

        self.metrics.serving.store(false, Ordering::Release);
        self.metrics.reset_bound_addr();
        self.metrics.reset_public_url();
        self.metrics.clear_registration();

        info!(listen = %active.bound_addr, "mesh relay server stopped");
        true
    }

    /// Toggles the Mesh Relay server on or off.
    /// Returns `Ok(true)` if started, `Ok(false)` if stopped, or `Err(msg)` on bind failure.
    pub async fn toggle(&self, state: Arc<ClientState>) -> Result<bool, String> {
        if self.stop().await {
            return Ok(false);
        }
        self.start(state).await.map(|_| true)
    }
}

/// Returns `true` when a `--mesh-url` value is a valid public HTTPS origin for registration.
#[must_use]
pub fn is_valid_mesh_https_url(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.starts_with("https://") && trimmed.len() > "https://".len()
}

/// Builds the JSON registration payload sent to `POST /api/mesh/register`.
#[must_use]
pub fn build_register_payload(url: &str, region: Option<&str>, callsign: &str) -> Value {
    let clean_url = url.trim().trim_end_matches('/');
    let clean_region = region
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(Value::from)
        .unwrap_or(Value::Null);
    json!({
        "url": clean_url,
        "region": clean_region,
        "callsign": callsign.trim(),
    })
}

/// Builds the `/health` JSON response matching `challenger-fleet-collector.py`'s schema.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_health_json(
    network: &str,
    peers: usize,
    clients: usize,
    max_clients: usize,
    unl_validators: usize,
    latest_ledger_seq: u32,
    uptime_secs: u64,
    proofs_served: u64,
    rpc_total: u64,
    rpc_ok: u64,
    rpc_errors: u64,
) -> Value {
    let unl_cached = unl_validators > 0;
    json!({
        "status": "ok",
        "network": network,
        "peers": peers,
        "peers_connected": peers,
        "clients": clients,
        "max_clients": max_clients,
        "capabilities": ["shamap_proofs", "http_rpc", "json_rpc_ws", "submit"],
        "unl_cached": unl_cached,
        "unl_validators": unl_validators,
        "latest_ledger_seq": latest_ledger_seq,
        "uptime_secs": uptime_secs,
        "proofs_served": proofs_served,
        "rpc_telemetry": {
            "total": rpc_total,
            "ok": rpc_ok,
            "errors": rpc_errors,
        },
    })
}

/// Extracts a `https://<slug>.trycloudflare.com` URL from a `cloudflared` log line.
pub(crate) fn extract_trycloudflare_url(line: &str) -> Option<String> {
    let idx = line.find("https://")?;
    let rest = &line[idx..];
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '|' | '"' | '\'' | ')' | ']' | '>'))
        .unwrap_or(rest.len());
    let candidate = rest[..end].trim_end_matches('/');
    let host = candidate.strip_prefix("https://")?;
    if host.ends_with(".trycloudflare.com")
        && host.len() > ".trycloudflare.com".len()
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        Some(candidate.to_owned())
    } else {
        None
    }
}

/// If `cloudflared` is available on `PATH`, spawns a zero-config outbound Cloudflare Quick Tunnel
/// pointing at `http://127.0.0.1:<port>`, extracts the public `https://*.trycloudflare.com` URL,
/// updates [`MeshMetrics`], and runs the 60s mesh registration heartbeat until shutdown.
async fn run_auto_quick_tunnel_and_register(
    port: u16,
    region: Option<String>,
    callsign: String,
    metrics: Arc<MeshMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt, BufReader};

    let target = format!("http://127.0.0.1:{port}");
    let mut child = match tokio::process::Command::new("cloudflared")
        .args(["tunnel", "--no-autoupdate", "--url", &target])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            debug!(
                error = %e,
                "cloudflared not found on PATH; mesh relay running locally without auto Quick Tunnel"
            );
            return;
        }
    };

    let Some(stderr) = child.stderr.take() else {
        return;
    };
    let mut lines = BufReader::new(stderr).lines();
    let deadline = tokio::time::sleep(Duration::from_secs(30));
    tokio::pin!(deadline);

    let tunnel_url = loop {
        tokio::select! {
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                let _ = child.kill().await;
                return;
            }
            _ = &mut deadline => {
                warn!("timed out waiting for cloudflared Quick Tunnel URL; keeping local relay active");
                let _ = child.kill().await;
                return;
            }
            res = lines.next_line() => {
                match res {
                    Ok(Some(line)) => {
                        if let Some(url) = extract_trycloudflare_url(&line) {
                            break url;
                        }
                    }
                    Ok(None) | Err(_) => {
                        let _ = child.kill().await;
                        return;
                    }
                }
            }
        }
    };

    info!(url = %tunnel_url, "auto Cloudflare Quick Tunnel active for mesh relay");
    metrics.set_public_url(Some(tunnel_url.clone()));

    let drain_task =
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });

    run_mesh_registration_loop(tunnel_url, region, callsign, metrics, shutdown_rx).await;

    drain_task.abort();
    let _ = child.kill().await;
}

async fn run_mesh_registration_loop(
    public_url: String,
    region: Option<String>,
    callsign: String,
    metrics: Arc<MeshMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let payload = build_register_payload(&public_url, region.as_deref(), &callsign).to_string();
    let headers: &[(&str, &str)] = &[
        ("Accept", "application/json"),
        ("Content-Type", "application/json"),
    ];

    // Give reverse proxy TLS issuance and initial P2P/UNL sync a moment before first POST.
    tokio::select! {
        biased;
        _ = wait_for_shutdown(&mut shutdown_rx) => return,
        _ = tokio::time::sleep(MESH_REGISTER_INITIAL_DELAY) => {}
    }

    let mut was_registered = false;
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let req_fut = xrpl_overlay::http::http_request(
            "POST",
            MESH_REGISTER_URL,
            Some(&payload),
            headers,
            MESH_REGISTER_TIMEOUT,
            MAX_MESH_REGISTER_RESP_BYTES,
        );
        let res = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            r = req_fut => r,
        };
        match res {
            Ok((status, body)) if (200..300).contains(&status) => {
                metrics.record_registration(true);
                if !was_registered {
                    was_registered = true;
                    info!(
                        url = %public_url,
                        status,
                        body = %body.chars().take(160).collect::<String>(),
                        "registered mesh relay with challenger registry"
                    );
                } else {
                    debug!(
                        url = %public_url,
                        status,
                        "refreshed mesh relay registration"
                    );
                }
            }
            Ok((status, body)) => {
                was_registered = false;
                metrics.record_registration(false);
                warn!(
                    url = %public_url,
                    status,
                    body = %body.chars().take(160).collect::<String>(),
                    "mesh relay registration returned non-2xx status"
                );
            }
            Err(e) => {
                was_registered = false;
                metrics.record_registration(false);
                warn!(
                    url = %public_url,
                    error = %e,
                    "mesh relay registration failed (will retry in 60s)"
                );
            }
        }

        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => break,
            _ = tokio::time::sleep(MESH_REGISTER_INTERVAL) => {}
        }
    }
}

fn cors_json_response(status: StatusCode, body: Value) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, OPTIONS"),
            (header::ACCESS_CONTROL_ALLOW_HEADERS, "Content-Type"),
        ],
        serde_json::to_string(&body).unwrap_or_default(),
    )
        .into_response()
}

async fn cors_preflight() -> Response {
    (
        StatusCode::NO_CONTENT,
        [
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, OPTIONS"),
            (header::ACCESS_CONTROL_ALLOW_HEADERS, "Content-Type"),
        ],
    )
        .into_response()
}

async fn mesh_health_handler(State(relay): State<MeshRelayState>) -> Response {
    let peers = relay.client.overlay.peers().await.len();
    let (unl_validators, latest_ledger_seq) = {
        let v = relay.client.verifier.read().await;
        (
            v.unl_count(),
            v.latest_quorum_header().map(|h| h.ledger_seq).unwrap_or(0),
        )
    };
    let payload = build_health_json(
        relay.client.config.network.as_str(),
        peers,
        relay.metrics.active_clients.load(Ordering::Relaxed),
        relay.metrics.max_clients,
        unl_validators,
        latest_ledger_seq,
        relay.client.started_at.elapsed().as_secs(),
        relay.metrics.proofs_served.load(Ordering::Relaxed),
        relay.metrics.rpc_total.load(Ordering::Relaxed),
        relay.metrics.rpc_ok.load(Ordering::Relaxed),
        relay.metrics.rpc_errors.load(Ordering::Relaxed),
    );
    cors_json_response(StatusCode::OK, payload)
}

async fn mesh_ready_handler(State(relay): State<MeshRelayState>) -> Response {
    let peers = relay.client.overlay.peers().await.len();
    let unl_cached = {
        let v = relay.client.verifier.read().await;
        v.unl_count() > 0
    };
    let ready = unl_cached && peers > 0;
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    cors_json_response(
        status,
        json!({
            "ready": ready,
            "unl_cached": unl_cached,
            "peers": peers,
        }),
    )
}

fn is_trusted_proxy_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// Returns true if `ip` lies in the RFC 2544 benchmark testing range (`198.18.0.0/15`).
fn is_rfc2544_benchmark_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            a == 198 && (b == 18 || b == 19)
        }
        IpAddr::V6(_) => false,
    }
}

fn is_valid_forwarded_client_ip(ip: IpAddr) -> bool {
    let canon = ip.to_canonical();
    !canon.is_unspecified() && !is_rfc2544_benchmark_ip(canon)
}

/// Returns the header string only when `name` appears exactly once (`count == 1`).
fn single_header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut vals = headers.get_all(name).iter();
    let first = vals.next()?;
    if vals.next().is_some() {
        return None;
    }
    first.to_str().ok()
}

fn extract_client_ip(headers: &HeaderMap, peer: Option<ConnectInfo<SocketAddr>>) -> Option<IpAddr> {
    let trust_cf = std::env::var("CHALLENGER_TRUST_CF_HEADERS").as_deref() == Ok("1");
    extract_client_ip_with_cf(headers, peer, trust_cf)
}

fn extract_client_ip_with_cf(
    headers: &HeaderMap,
    peer: Option<ConnectInfo<SocketAddr>>,
    trust_cf: bool,
) -> Option<IpAddr> {
    let peer_ip = peer.map(|ConnectInfo(addr)| addr.ip().to_canonical())?;
    if !is_trusted_proxy_ip(peer_ip) {
        return Some(peer_ip);
    }
    if trust_cf {
        if let Some(cf_ip) = single_header_str(headers, "cf-connecting-ip") {
            if let Ok(ip) = cf_ip.trim().parse::<IpAddr>() {
                let canon = ip.to_canonical();
                if is_valid_forwarded_client_ip(canon) {
                    return Some(canon);
                }
            }
        }
    }
    if let Some(xff) = single_header_str(headers, "x-forwarded-for") {
        for part in xff.rsplit(',').map(str::trim) {
            if let Ok(ip) = part.parse::<IpAddr>() {
                let canon = ip.to_canonical();
                if !is_trusted_proxy_ip(canon) && is_valid_forwarded_client_ip(canon) {
                    return Some(canon);
                }
            }
        }
    }
    if let Some(xri) = single_header_str(headers, "x-real-ip") {
        if let Ok(ip) = xri.trim().parse::<IpAddr>() {
            let canon = ip.to_canonical();
            if is_valid_forwarded_client_ip(canon) {
                return Some(canon);
            }
        }
    }
    Some(peer_ip)
}

async fn mesh_http_rpc_handler(State(relay): State<MeshRelayState>, body: String) -> Response {
    let Ok(_permit) = relay.http_limit.clone().try_acquire_owned() else {
        return cors_json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({
                "result": {
                    "status": "error",
                    "error": "tooBusy",
                    "error_message": "too many concurrent mesh HTTP RPC requests",
                }
            }),
        );
    };

    let req_started = Instant::now();
    let req_val: Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            relay
                .metrics
                .record_rpc("", false, req_started.elapsed().as_millis() as u64);
            return cors_json_response(
                StatusCode::OK,
                json!({
                    "result": {
                        "status": "error",
                        "error": "invalidRequest",
                        "error_message": format!("invalid JSON-RPC body: {e}"),
                    }
                }),
            );
        }
    };

    let method = req_val
        .get("method")
        .or_else(|| req_val.get("command"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let param = req_val
        .get("params")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or_else(|| req_val.clone());

    relay.client.rpc_requests.fetch_add(1, Ordering::Relaxed);
    let result = if is_mesh_local_only_method(method) {
        mesh_local_only_error(method)
    } else {
        match tokio::time::timeout(
            WS_CMD_TIMEOUT,
            dispatch_wallet_command(&relay.client, method, &param),
        )
        .await
        {
            Ok(val) => val,
            Err(_) => json!({
                "status": "error",
                "error": "timeout",
                "error_message": "RPC command timed out",
            }),
        }
    };

    let is_ok = result.get("status").and_then(Value::as_str) != Some("error")
        && result.get("error").is_none();
    relay
        .metrics
        .record_rpc(method, is_ok, req_started.elapsed().as_millis() as u64);

    cors_json_response(StatusCode::OK, json!({ "result": result }))
}

async fn mesh_ws_upgrade_handler(
    ws: WebSocketUpgrade,
    State(relay): State<MeshRelayState>,
    headers: HeaderMap,
    peer: Option<ConnectInfo<SocketAddr>>,
) -> Response {
    let client_ip = extract_client_ip(&headers, peer);
    let Some(guard) = relay.limiter.try_acquire(client_ip) else {
        return cors_json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({
                "status": "error",
                "error": "tooBusy",
                "error_message": "mesh relay WebSocket connection limit reached",
            }),
        );
    };

    let client = Arc::clone(&relay.client);
    let metrics = Arc::clone(&relay.metrics);
    let shutdown_rx = relay.shutdown_rx.clone();
    ws.max_message_size(MAX_MESH_MESSAGE_BYTES)
        .max_frame_size(MAX_MESH_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            let _guard = guard;
            handle_mesh_ws_connection(socket, client, metrics, shutdown_rx).await;
        })
}

async fn send_ws_timed(socket: &mut WebSocket, msg: Message) -> bool {
    matches!(
        tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(msg)).await,
        Ok(Ok(()))
    )
}

struct WsConnRateLimiter {
    window: Duration,
    max_cmds: usize,
    timestamps: VecDeque<Instant>,
}

impl WsConnRateLimiter {
    fn new(window: Duration, max_cmds: usize) -> Self {
        Self {
            window,
            max_cmds,
            timestamps: VecDeque::with_capacity(max_cmds.min(256)),
        }
    }

    fn allow(&mut self, now: Instant) -> bool {
        while let Some(&oldest) = self.timestamps.front() {
            if now.saturating_duration_since(oldest) >= self.window {
                self.timestamps.pop_front();
            } else {
                break;
            }
        }
        if self.timestamps.len() >= self.max_cmds {
            return false;
        }
        self.timestamps.push_back(now);
        true
    }
}

async fn handle_mesh_ws_connection(
    mut socket: WebSocket,
    state: Arc<ClientState>,
    metrics: Arc<MeshMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut ledger_rx: Option<broadcast::Receiver<LedgerClosedEvent>> = None;
    let mut ping_interval = tokio::time::interval(WS_PING_INTERVAL);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping_interval.tick().await;
    let mut last_activity = Instant::now();
    let mut cmd_rate_limiter = WsConnRateLimiter::new(WS_CMD_RATE_WINDOW, WS_CMD_RATE_MAX);
    let mut bad_frames: usize = 0;

    debug!("mesh WebSocket client connected");

    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                let _ = send_ws_timed(&mut socket, Message::Close(None)).await;
                break;
            }
            _ = ping_interval.tick() => {
                if last_activity.elapsed() >= WS_IDLE_TIMEOUT {
                    debug!("closing idle mesh WebSocket client");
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
                        debug!(error = %e, "mesh WebSocket receive error");
                        break;
                    }
                    None => break,
                };
                last_activity = Instant::now();
                match msg {
                    Message::Text(text) => {
                        let cmd_started = Instant::now();
                        if text.len() > MAX_MESH_MESSAGE_BYTES {
                            bad_frames += 1;
                            metrics.record_rpc("", false, cmd_started.elapsed().as_millis() as u64);
                            let err = ws_error_frame(None, "invalidRequest", "message exceeds 256 KiB limit");
                            if !send_ws_timed(&mut socket, Message::Text(err.to_string())).await {
                                break;
                            }
                            if bad_frames >= WS_MAX_BAD_FRAMES {
                                debug!("closing mesh WebSocket client after repeated malformed frames");
                                let _ = send_ws_timed(&mut socket, Message::Close(None)).await;
                                break;
                            }
                            continue;
                        }
                        let req: Value = match serde_json::from_str(&text) {
                            Ok(v) => v,
                            Err(e) => {
                                bad_frames += 1;
                                metrics.record_rpc("", false, cmd_started.elapsed().as_millis() as u64);
                                let err = ws_error_frame(None, "jsonInvalid", &format!("invalid JSON: {e}"));
                                if !send_ws_timed(&mut socket, Message::Text(err.to_string())).await {
                                    break;
                                }
                                if bad_frames >= WS_MAX_BAD_FRAMES {
                                    debug!("closing mesh WebSocket client after repeated malformed frames");
                                    let _ = send_ws_timed(&mut socket, Message::Close(None)).await;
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

                        if !cmd_rate_limiter.allow(cmd_started) {
                            metrics.record_rpc(command, false, cmd_started.elapsed().as_millis() as u64);
                            let err = ws_error_frame(
                                id,
                                "tooBusy",
                                "per-connection WebSocket command rate limit exceeded",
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
                            cmd if is_mesh_local_only_method(cmd) => mesh_local_only_error(cmd),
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

                        let is_ok = inner_res.get("status").and_then(Value::as_str) != Some("error")
                            && inner_res.get("error").is_none();
                        metrics.record_rpc(command, is_ok, cmd_started.elapsed().as_millis() as u64);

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
                        bad_frames += 1;
                        metrics.record_rpc("", false, 0);
                        let err = ws_error_frame(None, "invalidRequest", "binary WebSocket frames not supported");
                        if !send_ws_timed(&mut socket, Message::Text(err.to_string())).await {
                            break;
                        }
                        if bad_frames >= WS_MAX_BAD_FRAMES {
                            debug!("closing mesh WebSocket client after repeated malformed frames");
                            let _ = send_ws_timed(&mut socket, Message::Close(None)).await;
                            break;
                        }
                    }
                }
            }
        }
    }

    let _ = wallet_ws::DEFAULT_BASE_FEE_DROPS; // keep wallet_ws linkage explicit
    debug!("mesh WebSocket client disconnected");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_args_from;

    #[test]
    fn cli_flags_parse_join_mesh_defaults_and_overrides() {
        let default_cfg = parse_args_from(std::iter::empty::<&str>()).expect("default args");
        assert!(!default_cfg.mesh.enabled);
        assert_eq!(
            default_cfg.mesh.listen,
            "0.0.0.0:8080".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(default_cfg.mesh.public_url, None);
        assert_eq!(default_cfg.mesh.region, None);

        let mesh_cfg = parse_args_from([
            "--join-mesh",
            "--mesh-listen",
            "127.0.0.1:9090",
            "--mesh-url",
            "https://relay.example.com/",
            "--mesh-region",
            "eu-central",
        ])
        .expect("mesh args valid");
        assert!(mesh_cfg.mesh.enabled);
        assert_eq!(
            mesh_cfg.mesh.listen,
            "127.0.0.1:9090".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            mesh_cfg.mesh.public_url.as_deref(),
            Some("https://relay.example.com/")
        );
        assert_eq!(mesh_cfg.mesh.region.as_deref(), Some("eu-central"));

        let err = parse_args_from(["--mesh-listen", "not-an-addr"]).unwrap_err();
        assert!(err.contains("--mesh-listen"), "unexpected err: {err}");
    }

    #[test]
    fn health_json_matches_fleet_collector_schema() {
        let v = build_health_json(
            "mainnet",
            4,
            17,
            MAX_MESH_CLIENTS,
            35,
            95_123_456,
            3600,
            420,
            1000,
            995,
            5,
        );
        assert_eq!(v["status"], "ok");
        assert_eq!(v["network"], "mainnet");
        assert_eq!(v["peers"], 4);
        assert_eq!(v["peers_connected"], 4);
        assert_eq!(v["clients"], 17);
        assert_eq!(v["max_clients"], 1000);
        assert_eq!(v["unl_cached"], true);
        assert_eq!(v["unl_validators"], 35);
        assert_eq!(v["latest_ledger_seq"], 95_123_456);
        assert_eq!(v["uptime_secs"], 3600);
        assert_eq!(v["proofs_served"], 420);
        assert_eq!(v["rpc_telemetry"]["total"], 1000);
        assert_eq!(v["rpc_telemetry"]["ok"], 995);
        assert_eq!(v["rpc_telemetry"]["errors"], 5);

        let cold = build_health_json("testnet", 0, 0, 1000, 0, 0, 5, 0, 0, 0, 0);
        assert_eq!(cold["unl_cached"], false);
        assert_eq!(cold["unl_validators"], 0);
    }

    #[test]
    fn registration_payload_and_https_validation() {
        assert!(is_valid_mesh_https_url("https://my-node.example.com"));
        assert!(!is_valid_mesh_https_url("http://my-node.example.com"));
        assert!(!is_valid_mesh_https_url("https://"));
        assert!(!is_valid_mesh_https_url(""));

        let with_region = build_register_payload(
            "https://my-node.example.com/",
            Some("eu-central"),
            "Quorum-Falcon-A1",
        );
        assert_eq!(with_region["url"], "https://my-node.example.com");
        assert_eq!(with_region["region"], "eu-central");
        assert_eq!(with_region["callsign"], "Quorum-Falcon-A1");

        let auto_region =
            build_register_payload("https://my-node.example.com", None, "Apex-Runner-9F");
        assert_eq!(auto_region["url"], "https://my-node.example.com");
        assert!(auto_region["region"].is_null());
        assert_eq!(auto_region["callsign"], "Apex-Runner-9F");
    }

    #[test]
    fn client_limiter_enforces_global_and_per_ip_limits_and_releases_on_drop() {
        let cfg = MeshConfig {
            enabled: true,
            ..MeshConfig::default()
        };
        let mut metrics = MeshMetrics::from_config(&cfg);
        metrics.max_clients = 3;
        let metrics = Arc::new(metrics);
        let limiter = Arc::new(ClientLimiter::new(Arc::clone(&metrics), 2));

        let ip1: IpAddr = "198.51.100.10".parse().unwrap();
        let ip2: IpAddr = "198.51.100.11".parse().unwrap();

        let g1 = limiter.try_acquire(Some(ip1)).expect("slot 1");
        let g2 = limiter.try_acquire(Some(ip1)).expect("slot 2");
        assert!(limiter.try_acquire(Some(ip1)).is_none(), "per-IP cap hit");

        let g3 = limiter.try_acquire(Some(ip2)).expect("slot 3");
        assert!(limiter.try_acquire(Some(ip2)).is_none(), "global cap hit");
        assert_eq!(metrics.active_clients.load(Ordering::Relaxed), 3);

        drop(g1);
        assert_eq!(metrics.active_clients.load(Ordering::Relaxed), 2);
        let g4 = limiter.try_acquire(Some(ip1)).expect("slot freed for ip1");
        assert_eq!(metrics.active_clients.load(Ordering::Relaxed), 3);

        drop(g2);
        drop(g3);
        drop(g4);
        assert_eq!(metrics.active_clients.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn metrics_snapshot_tracks_latency_percentiles_and_registration() {
        let cfg = MeshConfig {
            public_url: Some("https://relay.example.com".to_owned()),
            region: Some("eu-central".to_owned()),
            ..MeshConfig::default()
        };
        let metrics = MeshMetrics::from_config(&cfg);

        for ms in [1u64, 2, 3, 4, 10, 20, 50, 100] {
            metrics.record_rpc("account_info", true, ms);
        }
        metrics.record_rpc("server_info", false, 5);
        metrics.record_registration(true);

        let snap = metrics.snapshot();
        assert!(!snap.serving);
        assert_eq!(snap.rpc_total, 9);
        assert_eq!(snap.rpc_errors, 1);
        assert_eq!(snap.proofs_served, 8);
        assert!(snap.p50_ms >= 3 && snap.p50_ms <= 5, "p50={}", snap.p50_ms);
        assert!(snap.p95_ms >= 50, "p95={}", snap.p95_ms);
        assert_eq!(snap.last_reg_ok, Some(true));
        assert!(snap.last_reg_secs_ago.is_some());
    }

    #[tokio::test]
    async fn mesh_relay_controller_live_start_health_stop_and_port_release() {
        use std::collections::VecDeque;
        use std::sync::atomic::AtomicU32;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::sync::{Mutex, RwLock};
        use xrpl_crypto::{KeyType, NodePrivateKey, SecretKey};
        use xrpl_light_core::LightVerifier;
        use xrpl_overlay::{OverlayConfig, OverlayManager};

        let mut cfg = parse_args_from(std::iter::empty::<&str>()).expect("default args");
        cfg.mesh.listen = "127.0.0.1:0".parse().unwrap();

        let verifier = LightVerifier::new(&cfg.publisher_key).expect("verifier");
        let node_sk = NodePrivateKey::from_secret_key(SecretKey::random());
        let node_pk = node_sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let overlay_cfg = OverlayConfig::new(node_pk, node_sk, "127.0.0.1:0".parse().unwrap());
        let (overlay, _rx) = OverlayManager::start(overlay_cfg).await.unwrap();
        let proposer = crate::stateless::StatelessProposer::new(false, None, Some(0)).unwrap();

        let mesh_metrics = Arc::new(MeshMetrics::from_config(&cfg.mesh));
        let controller = Arc::new(MeshRelayController::new(
            cfg.mesh.clone(),
            "Relay-Test-01".to_owned(),
            Arc::clone(&mesh_metrics),
        ));

        let state = Arc::new(ClientState {
            config: cfg,
            overlay,
            verifier: RwLock::new(verifier),
            proposer: Mutex::new(proposer),
            verify_stats: crate::StatelessVerifyStats::new(false),
            pending_proofs: Mutex::new(HashMap::new()),
            cookie_to_proof: StdMutex::new(HashMap::new()),
            pending_raw_ledger_data: Arc::new(Mutex::new(HashMap::new())),
            next_cookie: AtomicU64::new(1),
            proof_rr: AtomicUsize::new(0),
            peer_latency: crate::PeerLatencyTracker::default(),
            discovered_peers: Mutex::new(VecDeque::new()),
            rpc_requests: AtomicU64::new(0),
            header_requests: crate::HeaderRequestStats::default(),
            duplicate_signed_messages: AtomicU64::new(0),
            started_at: Instant::now(),
            ledger_tx: broadcast::channel(16).0,
            last_broadcast_seq: AtomicU32::new(0),
            fee_cache: RwLock::new(None),
            fee_fetch_lock: Mutex::new(()),
            account_objects_sem: Semaphore::new(4),
            object_proof_sem: Semaphore::new(16),
            tx_set_sem: Semaphore::new(crate::TX_SET_MAX_CONCURRENT),
            recent_submits: Mutex::new(HashMap::new()),
            mesh_metrics: Arc::clone(&mesh_metrics),
            mesh_controller: Arc::clone(&controller),
        });

        assert!(!mesh_metrics.is_serving());

        // 1. Live start via toggle()
        let started = controller
            .toggle(Arc::clone(&state))
            .await
            .expect("start relay");
        assert!(started);
        assert!(mesh_metrics.is_serving());
        let bound_addr = mesh_metrics.listen_addr();
        assert_ne!(bound_addr.port(), 0, "ephemeral port should be assigned");

        // 2. GET /health returns 200 OK with expected JSON payload
        let mut stream = tokio::net::TcpStream::connect(bound_addr)
            .await
            .expect("connect to live relay");
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write request");
        let mut resp_bytes = Vec::new();
        stream
            .read_to_end(&mut resp_bytes)
            .await
            .expect("read response");
        let resp_str = String::from_utf8_lossy(&resp_bytes);
        assert!(
            resp_str.starts_with("HTTP/1.1 200 OK"),
            "unexpected health status: {resp_str}"
        );
        assert!(
            resp_str.contains("\"status\":\"ok\""),
            "unexpected health body: {resp_str}"
        );

        // 2b. POST / with tx_set is rejected on public mesh relays
        let mut rpc_stream = tokio::net::TcpStream::connect(bound_addr)
            .await
            .expect("connect to live relay for rpc");
        let rpc_body = r#"{"method":"tx_set","params":[{}]}"#;
        let rpc_req = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            rpc_body.len(),
            rpc_body
        );
        rpc_stream
            .write_all(rpc_req.as_bytes())
            .await
            .expect("write tx_set request");
        let mut rpc_resp = Vec::new();
        rpc_stream
            .read_to_end(&mut rpc_resp)
            .await
            .expect("read tx_set response");
        let rpc_str = String::from_utf8_lossy(&rpc_resp);
        assert!(
            rpc_str.contains("\"error\":\"noPermission\""),
            "expected tx_set to be rejected on public mesh relay, got: {rpc_str}"
        );

        // 3. Live stop via toggle()
        let stopped_state = controller
            .toggle(Arc::clone(&state))
            .await
            .expect("stop relay");
        assert!(!stopped_state);
        assert!(!mesh_metrics.is_serving());

        // 4. Port is cleanly released and can be re-bound immediately
        let rebind = tokio::net::TcpListener::bind(bound_addr).await;
        assert!(
            rebind.is_ok(),
            "expected port {bound_addr} to be cleanly released after stop, got: {:?}",
            rebind.err()
        );
        let occupied = rebind.unwrap();

        // 5. Attempting to start on an occupied port returns Err cleanly without panicking
        let conflict_cfg = MeshConfig {
            enabled: false,
            listen: bound_addr,
            public_url: None,
            region: None,
        };
        let conflict_metrics = Arc::new(MeshMetrics::from_config(&conflict_cfg));
        let conflict_ctrl = MeshRelayController::new(
            conflict_cfg,
            "Conflict-Node".to_owned(),
            Arc::clone(&conflict_metrics),
        );
        let err = conflict_ctrl.toggle(Arc::clone(&state)).await.unwrap_err();
        assert!(err.contains("failed to bind"), "unexpected err: {err}");
        assert!(!conflict_metrics.is_serving());
        drop(occupied);
    }

    #[test]
    fn mesh_local_only_methods_include_tx_set_and_verify_witness() {
        assert!(is_mesh_local_only_method("tx_set"));
        assert!(is_mesh_local_only_method("verify_witness"));
        assert!(!is_mesh_local_only_method("account_info"));
    }

    #[test]
    fn extract_client_ip_rejects_duplicate_headers_and_rfc2544_synthetic_ips() {
        let proxy = Some(ConnectInfo(
            "127.0.0.1:12345".parse::<SocketAddr>().unwrap(),
        ));
        let proxy_ip: IpAddr = "127.0.0.1".parse().unwrap();

        // By default (trust_cf=false), cf-connecting-ip is ignored to prevent spoofing behind Caddy/nginx.
        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", "203.0.113.5".parse().unwrap());
        assert_eq!(extract_client_ip_with_cf(&h, proxy, false), Some(proxy_ip));
        // When trust_cf=true, a single valid cf-connecting-ip is accepted.
        assert_eq!(
            extract_client_ip_with_cf(&h, proxy, true),
            Some("203.0.113.5".parse().unwrap())
        );

        // Duplicate cf-connecting-ip / x-forwarded-for / x-real-ip headers are rejected.
        for name in ["cf-connecting-ip", "x-forwarded-for", "x-real-ip"] {
            let mut dup = HeaderMap::new();
            dup.append(name, "203.0.113.1".parse().unwrap());
            dup.append(name, "203.0.113.2".parse().unwrap());
            assert_eq!(
                extract_client_ip_with_cf(&dup, proxy, true),
                Some(proxy_ip),
                "duplicate {name} must be rejected"
            );
        }

        // RFC 2544 synthetic benchmark IPs (198.18.0.0/15 and IPv4-mapped IPv6) are rejected.
        for synthetic in ["198.18.0.1", "198.19.255.254", "::ffff:198.18.1.2"] {
            for name in ["cf-connecting-ip", "x-forwarded-for", "x-real-ip"] {
                let mut h = HeaderMap::new();
                h.insert(name, synthetic.parse().unwrap());
                assert_eq!(
                    extract_client_ip_with_cf(&h, proxy, true),
                    Some(proxy_ip),
                    "RFC 2544 IP {synthetic} in {name} must be rejected"
                );
            }
        }
    }

    #[test]
    fn ws_conn_rate_limiter_enforces_sliding_window() {
        let mut limiter = WsConnRateLimiter::new(WS_CMD_RATE_WINDOW, WS_CMD_RATE_MAX);
        let t0 = Instant::now();
        for _ in 0..WS_CMD_RATE_MAX {
            assert!(limiter.allow(t0));
        }
        assert!(
            !limiter.allow(t0 + Duration::from_secs(5)),
            "121st command within 10s window must be rejected"
        );
        assert!(
            limiter.allow(t0 + WS_CMD_RATE_WINDOW),
            "command after 10s window elapses must be allowed"
        );
    }
}
