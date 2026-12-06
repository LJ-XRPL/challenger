//! Built-in `--join-mesh` public relay server for `challenger-light`.
//!
//! Serves public XRPL JSON-RPC (`POST /`, `POST /rpc`), WebSocket JSON-RPC with
//! live `ledgerClosed` stream subscriptions (`GET /rpc`), health telemetry
//! (`GET /health`), and readiness probes (`GET /ready`) directly from the light
//! client's already-running [`ClientState`] (zero duplicate P2P connections).
//!
//! When `--mesh-url https://...` is provided, also runs a non-fatal 60-second
//! registration heartbeat against `https://challenger.lukejudges.com/api/mesh/register`.

use std::collections::HashMap;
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
use tokio::sync::{broadcast, Semaphore};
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

/// Timeout for a single mesh registration HTTP POST.
const MESH_REGISTER_TIMEOUT: Duration = Duration::from_secs(5);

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
                .expect("valid default mesh listen addr"),
            public_url: None,
            region: None,
        }
    }
}

/// Shared live telemetry for the mesh relay (read by `/health` and the TUI).
#[derive(Debug)]
pub struct MeshMetrics {
    pub enabled: bool,
    pub listen: SocketAddr,
    pub public_url: Option<String>,
    pub region: Option<String>,
    pub active_clients: AtomicUsize,
    pub max_clients: usize,
    pub proofs_served: AtomicU64,
    pub rpc_total: AtomicU64,
    pub rpc_ok: AtomicU64,
    pub rpc_errors: AtomicU64,
    pub registrations_ok: AtomicU64,
    pub last_register_ok: AtomicBool,
}

impl MeshMetrics {
    pub fn from_config(cfg: &MeshConfig) -> Self {
        Self {
            enabled: cfg.enabled,
            listen: cfg.listen,
            public_url: cfg.public_url.clone(),
            region: cfg.region.clone(),
            active_clients: AtomicUsize::new(0),
            max_clients: MAX_MESH_CLIENTS,
            proofs_served: AtomicU64::new(0),
            rpc_total: AtomicU64::new(0),
            rpc_ok: AtomicU64::new(0),
            rpc_errors: AtomicU64::new(0),
            registrations_ok: AtomicU64::new(0),
            last_register_ok: AtomicBool::new(false),
        }
    }

    pub fn record_rpc(&self, method: &str, is_ok: bool) {
        self.rpc_total.fetch_add(1, Ordering::Relaxed);
        if is_ok {
            self.rpc_ok.fetch_add(1, Ordering::Relaxed);
            if is_proof_method(method) {
                self.proofs_served.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            self.rpc_errors.fetch_add(1, Ordering::Relaxed);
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
}

/// Builds the axum `Router` for the public `--join-mesh` relay server.
pub(crate) fn build_mesh_router(client: Arc<ClientState>, metrics: Arc<MeshMetrics>) -> Router {
    let limiter = Arc::new(ClientLimiter::new(
        Arc::clone(&metrics),
        MAX_MESH_CLIENTS_PER_IP,
    ));
    let relay_state = MeshRelayState {
        client,
        metrics,
        limiter,
        http_limit: Arc::new(Semaphore::new(MAX_MESH_HTTP_INFLIGHT)),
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

/// Spawns the public `--join-mesh` HTTP/WS relay server and optional 60s registration loop.
pub(crate) async fn spawn_mesh_relay(
    client: Arc<ClientState>,
    metrics: Arc<MeshMetrics>,
    callsign: String,
) -> Result<SocketAddr, String> {
    let listen_addr = metrics.listen;
    let listener = tokio::net::TcpListener::bind(listen_addr)
        .await
        .map_err(|e| format!("failed to bind --mesh-listen {listen_addr}: {e}"))?;
    let bound_addr = listener.local_addr().unwrap_or(listen_addr);

    let router = build_mesh_router(Arc::clone(&client), Arc::clone(&metrics));
    tokio::spawn(async move {
        if let Err(e) = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        {
            warn!(error = %e, "mesh relay server exited with error");
        }
    });

    if let Some(public_url) = metrics.public_url.clone() {
        let trimmed = public_url.trim().to_owned();
        if is_valid_mesh_https_url(&trimmed) {
            let region = metrics.region.clone();
            let reg_metrics = Arc::clone(&metrics);
            tokio::spawn(run_mesh_registration_loop(
                trimmed,
                region,
                callsign,
                reg_metrics,
            ));
        } else {
            warn!(
                mesh_url = %trimmed,
                "ignoring --mesh-url because it does not start with https://"
            );
        }
    }

    info!(
        listen = %bound_addr,
        mesh_url = metrics.public_url.as_deref().unwrap_or("(unregistered)"),
        region = metrics.region.as_deref().unwrap_or("auto"),
        "mesh relay server listening"
    );

    Ok(bound_addr)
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

async fn run_mesh_registration_loop(
    public_url: String,
    region: Option<String>,
    callsign: String,
    metrics: Arc<MeshMetrics>,
) {
    let payload = build_register_payload(&public_url, region.as_deref(), &callsign).to_string();
    let headers: &[(&str, &str)] = &[
        ("Accept", "application/json"),
        ("Content-Type", "application/json"),
    ];

    loop {
        match xrpl_overlay::http::http_request(
            "POST",
            MESH_REGISTER_URL,
            Some(&payload),
            headers,
            MESH_REGISTER_TIMEOUT,
            MAX_MESH_REGISTER_RESP_BYTES,
        )
        .await
        {
            Ok((status, _body)) if (200..300).contains(&status) => {
                metrics.registrations_ok.fetch_add(1, Ordering::Relaxed);
                metrics.last_register_ok.store(true, Ordering::Relaxed);
                debug!(
                    url = %public_url,
                    status,
                    "registered mesh relay with challenger registry"
                );
            }
            Ok((status, body)) => {
                metrics.last_register_ok.store(false, Ordering::Relaxed);
                warn!(
                    url = %public_url,
                    status,
                    body = %body.chars().take(160).collect::<String>(),
                    "mesh relay registration returned non-2xx status"
                );
            }
            Err(e) => {
                metrics.last_register_ok.store(false, Ordering::Relaxed);
                warn!(
                    url = %public_url,
                    error = %e,
                    "mesh relay registration failed (will retry in 60s)"
                );
            }
        }

        tokio::time::sleep(MESH_REGISTER_INTERVAL).await;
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

fn extract_client_ip(headers: &HeaderMap, peer: Option<ConnectInfo<SocketAddr>>) -> Option<IpAddr> {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next().map(str::trim) {
            if let Ok(ip) = first.parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }
    if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        if let Ok(ip) = xri.trim().parse::<IpAddr>() {
            return Some(ip);
        }
    }
    peer.map(|ConnectInfo(addr)| addr.ip())
}

async fn mesh_http_rpc_handler(
    State(relay): State<MeshRelayState>,
    body: String,
) -> Response {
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

    let req_val: Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            relay.metrics.record_rpc("", false);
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
    let result = match tokio::time::timeout(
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
    };

    let is_ok = result.get("status").and_then(Value::as_str) != Some("error")
        && result.get("error").is_none();
    relay.metrics.record_rpc(method, is_ok);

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
    ws.max_message_size(MAX_MESH_MESSAGE_BYTES)
        .max_frame_size(MAX_MESH_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            let _guard = guard;
            handle_mesh_ws_connection(socket, client, metrics).await;
        })
}

async fn send_ws_timed(socket: &mut WebSocket, msg: Message) -> bool {
    matches!(
        tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(msg)).await,
        Ok(Ok(()))
    )
}

async fn handle_mesh_ws_connection(
    mut socket: WebSocket,
    state: Arc<ClientState>,
    metrics: Arc<MeshMetrics>,
) {
    let mut ledger_rx: Option<broadcast::Receiver<LedgerClosedEvent>> = None;
    let mut ping_interval = tokio::time::interval(WS_PING_INTERVAL);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping_interval.tick().await;
    let mut last_activity = Instant::now();

    debug!("mesh WebSocket client connected");

    loop {
        tokio::select! {
            biased;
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
                        if text.len() > MAX_MESH_MESSAGE_BYTES {
                            metrics.record_rpc("", false);
                            let err = ws_error_frame(None, "invalidRequest", "message exceeds 256 KiB limit");
                            if !send_ws_timed(&mut socket, Message::Text(err.to_string())).await {
                                break;
                            }
                            continue;
                        }
                        let req: Value = match serde_json::from_str(&text) {
                            Ok(v) => v,
                            Err(e) => {
                                metrics.record_rpc("", false);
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

                        let is_ok = inner_res.get("status").and_then(Value::as_str) != Some("error")
                            && inner_res.get("error").is_none();
                        metrics.record_rpc(command, is_ok);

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
                        metrics.record_rpc("", false);
                        let err = ws_error_frame(None, "invalidRequest", "binary WebSocket frames not supported");
                        if !send_ws_timed(&mut socket, Message::Text(err.to_string())).await {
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
        assert_eq!(default_cfg.mesh.listen, "0.0.0.0:8080".parse::<SocketAddr>().unwrap());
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
        assert_eq!(mesh_cfg.mesh.listen, "127.0.0.1:9090".parse::<SocketAddr>().unwrap());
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

        let auto_region = build_register_payload(
            "https://my-node.example.com",
            None,
            "Apex-Runner-9F",
        );
        assert_eq!(auto_region["url"], "https://my-node.example.com");
        assert!(auto_region["region"].is_null());
        assert_eq!(auto_region["callsign"], "Apex-Runner-9F");
    }

    #[test]
    fn client_limiter_enforces_global_and_per_ip_limits_and_releases_on_drop() {
        let mut cfg = MeshConfig::default();
        cfg.enabled = true;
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
}
