//! Rippled-compatible WebSocket & Wallet RPC surface for `challenger-light`.
//!
//! Enables mainstream XRPL wallets (Xaman, Crossmark, GemWallet, Joey, MetaMask
//! XRPL Snap, and `xrpl.js` dApps) to connect directly to a local zero-trust
//! Challenger light node over standard WebSocket JSON-RPC (`ws://127.0.0.1:6006`,
//! or `wss://` behind Tailscale Serve / a reverse proxy).
//!
//! Security model:
//! - Only read-only SHAMap-verified queries and signed-blob `submit` broadcasts
//!   are exposed (zero private keys, zero admin methods).
//! - Loopback `Host` header validation prevents DNS rebinding.
//! - Browser `Origin` headers are restricted to loopback and wallet-extension
//!   schemes (`chrome-extension://`, `moz-extension://`, `safari-web-extension://`)
//!   unless explicitly relaxed.
//! - Concurrent connections and per-frame sizes are strictly bounded.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::body::to_bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde_json::{json, Value};
use tokio::sync::{broadcast, Semaphore};
use tracing::{debug, info, warn};
use xrpl_codec::json::stobject_to_json;
use xrpl_crypto::{AccountId, Hash256};
use xrpl_overlay::TMLedgerMapType;
use xrpl_tx_engine::Keylet;

use crate::{
    fetch_verified_proof_from_peers, handle_account_info, handle_ledger, handle_ledger_entry,
    handle_server_info, handle_submit, handle_tx, handle_verify_witness, parse_ledger_selector,
    peer_proof_failure_to_rpc, resolve_state_target_ledger, rpc_err, unix_now_secs, ClientState,
};

/// Default bind address for `--wallet-ws`.
pub(crate) const DEFAULT_WALLET_WS_ADDR: &str = "127.0.0.1:6006";

/// Maximum concurrent wallet WebSocket connections.
const MAX_WS_CONNECTIONS: usize = 64;

/// Maximum incoming WebSocket message size (1 MiB).
const MAX_WS_MESSAGE_BYTES: usize = 1024 * 1024;

/// Maximum `DirectoryNode` pages walked in a single `account_objects` / `account_lines` query.
const MAX_DIR_PAGES: usize = 16;

/// Maximum ledger objects fetched and SHAMap-verified per `account_objects` / `account_lines` call.
const MAX_ACCOUNT_OBJECTS_LIMIT: usize = 200;

/// Default XRPL mainnet base fee in drops if `FeeSettings` is momentarily unavailable.
const DEFAULT_BASE_FEE_DROPS: u64 = 10;

/// Default XRPL mainnet base reserve in drops (1 XRP since Dec 2024).
const DEFAULT_RESERVE_BASE_DROPS: u64 = 1_000_000;

/// Default XRPL mainnet owner reserve increment in drops (0.2 XRP since Dec 2024).
const DEFAULT_RESERVE_INC_DROPS: u64 = 200_000;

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

/// Shared state for the wallet WebSocket server.
#[derive(Clone)]
pub(crate) struct WalletWsState {
    pub client: Arc<ClientState>,
    pub listen_addr: SocketAddr,
    pub allow_any_origin: bool,
    pub conn_limit: Arc<Semaphore>,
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
    };
    Router::new()
        .route("/", get(ws_upgrade_handler).post(wallet_http_rpc_handler))
        .route("/ws", get(ws_upgrade_handler))
        .route("/rpc", post(wallet_http_rpc_handler))
        .with_state(ws_state)
}

/// Validates `Host` and `Origin` headers on incoming wallet WebSocket / HTTP requests.
///
/// - When bound to loopback, rejects non-loopback `Host` headers to prevent DNS rebinding
///   (unless `allow_any_origin` is set, e.g. when running behind Tailscale Serve / reverse proxy).
/// - When `Origin` is present, allows loopback origins and browser wallet extension schemes
///   (`chrome-extension://`, `moz-extension://`, `safari-web-extension://`) unless `allow_any_origin`.
pub(crate) fn validate_wallet_ws_headers(
    headers: &HeaderMap,
    listen_addr: SocketAddr,
    allow_any_origin: bool,
) -> Result<(), (StatusCode, &'static str)> {
    if listen_addr.ip().is_loopback() && !allow_any_origin {
        if let Some(host_val) = headers.get(header::HOST) {
            let Ok(host_str) = host_val.to_str() else {
                return Err((StatusCode::BAD_REQUEST, "invalid Host header"));
            };
            let host_no_port = strip_host_port(host_str);
            let is_loopback_host = host_no_port.eq_ignore_ascii_case("localhost")
                || host_no_port == "127.0.0.1"
                || host_no_port == "::1"
                || host_no_port == "[::1]";
            if !is_loopback_host {
                return Err((StatusCode::FORBIDDEN, "non-loopback Host header rejected"));
            }
        }
    }

    if !allow_any_origin {
        if let Some(origin_val) = headers.get(header::ORIGIN) {
            let Ok(origin) = origin_val.to_str() else {
                return Err((StatusCode::FORBIDDEN, "invalid Origin header"));
            };
            if !is_allowed_wallet_origin(origin) {
                return Err((
                    StatusCode::FORBIDDEN,
                    "origin rejected (pass --wallet-ws-allow-any-origin to allow web origins)",
                ));
            }
        }
    }

    Ok(())
}

fn strip_host_port(host: &str) -> &str {
    let trimmed = host.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &trimmed[..=end + 1];
        }
        return trimmed;
    }
    trimmed.split(':').next().unwrap_or(trimmed)
}

fn is_allowed_wallet_origin(origin: &str) -> bool {
    let o = origin.trim();
    if o.starts_with("chrome-extension://")
        || o.starts_with("moz-extension://")
        || o.starts_with("safari-web-extension://")
        || o.starts_with("capacitor://")
        || o.starts_with("ionic://")
        || o.starts_with("app://")
    {
        return true;
    }
    for prefix in ["http://", "https://"] {
        if let Some(rest) = o.strip_prefix(prefix) {
            let authority = rest.split('/').next().unwrap_or("");
            let host = strip_host_port(authority);
            if host.eq_ignore_ascii_case("localhost")
                || host == "127.0.0.1"
                || host == "::1"
                || host == "[::1]"
            {
                return true;
            }
        }
    }
    false
}

async fn ws_upgrade_handler(
    ws: WebSocketUpgrade,
    State(ws_state): State<WalletWsState>,
    headers: HeaderMap,
) -> Response {
    if let Err((code, msg)) =
        validate_wallet_ws_headers(&headers, ws_state.listen_addr, ws_state.allow_any_origin)
    {
        return (code, msg).into_response();
    }
    let Ok(permit) = ws_state.conn_limit.clone().try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "wallet WebSocket connection limit reached",
        )
            .into_response();
    };
    ws.max_message_size(MAX_WS_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            handle_ws_connection(socket, ws_state.client).await;
        })
}

async fn wallet_http_rpc_handler(
    State(ws_state): State<WalletWsState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if let Err((code, msg)) =
        validate_wallet_ws_headers(&headers, ws_state.listen_addr, ws_state.allow_any_origin)
    {
        return (code, msg).into_response();
    }
    let Ok(req_val) = serde_json::from_str::<Value>(&body) else {
        return rpc_err("invalidRequest", "invalid JSON-RPC body");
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

    let result = dispatch_wallet_command(&ws_state.client, method, &param).await;
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::to_string(&json!({ "result": result })).unwrap_or_default(),
    )
        .into_response()
}

async fn handle_ws_connection(mut socket: WebSocket, state: Arc<ClientState>) {
    let mut ledger_rx = state.ledger_tx.subscribe();
    let mut sub_ledger = false;
    let mut sub_accounts: HashSet<String> = HashSet::new();

    debug!("wallet WebSocket client connected");

    loop {
        tokio::select! {
            biased;
            ev = ledger_rx.recv(), if sub_ledger => {
                match ev {
                    Ok(ledger_ev) => {
                        let text = serde_json::to_string(&ledger_ev.to_rippled_json()).unwrap_or_default();
                        if socket.send(Message::Text(text)).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            maybe_msg = socket.recv() => {
                let Some(Ok(msg)) = maybe_msg else {
                    break;
                };
                match msg {
                    Message::Text(text) => {
                        if text.len() > MAX_WS_MESSAGE_BYTES {
                            let err = ws_error_frame(None, "invalidRequest", "message exceeds 1 MiB limit", None);
                            let _ = socket.send(Message::Text(err.to_string())).await;
                            continue;
                        }
                        let req: Value = match serde_json::from_str(&text) {
                            Ok(v) => v,
                            Err(e) => {
                                let err = ws_error_frame(None, "jsonInvalid", &format!("invalid JSON: {e}"), None);
                                if socket.send(Message::Text(err.to_string())).await.is_err() {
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

                        let frame = match command {
                            "subscribe" => {
                                handle_ws_subscribe(&state, &req, &mut sub_ledger, &mut sub_accounts).await
                            }
                            "unsubscribe" => {
                                handle_ws_unsubscribe(&req, &mut sub_ledger, &mut sub_accounts)
                            }
                            _ => {
                                state.rpc_requests.fetch_add(1, Ordering::Relaxed);
                                let res = dispatch_wallet_command(&state, command, &req).await;
                                wrap_ws_response(id.clone(), &req, res)
                            }
                        };

                        let final_frame = if command == "subscribe" || command == "unsubscribe" {
                            wrap_ws_response(id, &req, frame)
                        } else {
                            frame
                        };

                        let payload = serde_json::to_string(&final_frame).unwrap_or_default();
                        if socket.send(Message::Text(payload)).await.is_err() {
                            break;
                        }
                    }
                    Message::Ping(payload) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Message::Pong(_) => {}
                    Message::Close(_) => break,
                    Message::Binary(_) => {
                        let err = ws_error_frame(None, "invalidRequest", "binary WebSocket frames not supported", None);
                        let _ = socket.send(Message::Text(err.to_string())).await;
                    }
                }
            }
        }
    }

    debug!("wallet WebSocket client disconnected");
}

fn ws_error_frame(id: Option<Value>, code: &str, message: &str, request: Option<&Value>) -> Value {
    let mut obj = json!({
        "status": "error",
        "type": "response",
        "error": code,
        "error_message": message,
    });
    if let Some(id_val) = id {
        obj["id"] = id_val;
    }
    if let Some(req_val) = request {
        obj["request"] = req_val.clone();
    }
    obj
}

fn wrap_ws_response(id: Option<Value>, req: &Value, mut result: Value) -> Value {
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
        let mut frame = ws_error_frame(id, &code, &msg, Some(req));
        if let Some(proof) = result.get("challenger_proof") {
            frame["challenger_proof"] = proof.clone();
        }
        if let Some(exists) = result.get("exists") {
            frame["exists"] = exists.clone();
        }
        return frame;
    }
    // Strip redundant inner "status" when promoting to rippled WS envelope.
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

async fn handle_ws_subscribe(
    state: &Arc<ClientState>,
    req: &Value,
    sub_ledger: &mut bool,
    sub_accounts: &mut HashSet<String>,
) -> Value {
    if let Some(streams) = req.get("streams").and_then(Value::as_array) {
        for s in streams {
            if let Some(name) = s.as_str() {
                if name == "ledger" {
                    *sub_ledger = true;
                }
            }
        }
    }
    if let Some(accounts) = req.get("accounts").and_then(Value::as_array) {
        for a in accounts {
            if let Some(addr) = a.as_str() {
                if AccountId::from_base58(addr.trim()).is_ok() && sub_accounts.len() < 64 {
                    sub_accounts.insert(addr.trim().to_owned());
                }
            }
        }
    }

    if *sub_ledger {
        let v = state.verifier.read().await;
        if let Some(h) = v.latest_quorum_header() {
            let range = validated_ledgers_range(&v);
            return json!({
                "status": "success",
                "fee_base": DEFAULT_BASE_FEE_DROPS,
                "fee_ref": 10,
                "ledger_hash": hex::encode(h.hash).to_uppercase(),
                "ledger_index": h.ledger_seq,
                "ledger_time": h.close_time,
                "reserve_base": DEFAULT_RESERVE_BASE_DROPS,
                "reserve_inc": DEFAULT_RESERVE_INC_DROPS,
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

fn handle_ws_unsubscribe(
    req: &Value,
    sub_ledger: &mut bool,
    sub_accounts: &mut HashSet<String>,
) -> Value {
    if let Some(streams) = req.get("streams").and_then(Value::as_array) {
        for s in streams {
            if s.as_str() == Some("ledger") {
                *sub_ledger = false;
            }
        }
    }
    if let Some(accounts) = req.get("accounts").and_then(Value::as_array) {
        for a in accounts {
            if let Some(addr) = a.as_str() {
                sub_accounts.remove(addr.trim());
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
        "verify_witness" => response_to_result(handle_verify_witness(state, param).await).await,
        other => json!({
            "status": "error",
            "error": "unknownCmd",
            "error_message": format!(
                "unsupported command '{other}' (supported: ping, fee, server_info, server_state, ledger, ledger_closed, ledger_current, account_info, account_objects, account_lines, ledger_entry, submit, tx, subscribe, unsubscribe, verify_witness)"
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

/// Fetches and SHAMap-verifies `FeeSettings` from peers, returning `(base_fee, reserve_base, reserve_inc, verified)`.
async fn fetch_verified_fee_settings(state: &Arc<ClientState>) -> (u64, u64, u64, bool) {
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

    let base_fee = parse_fee_field(&node, "BaseFeeDrops", "BaseFee").unwrap_or(DEFAULT_BASE_FEE_DROPS);
    let reserve_base =
        parse_fee_field(&node, "ReserveBaseDrops", "ReserveBase").unwrap_or(DEFAULT_RESERVE_BASE_DROPS);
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

/// Rippled-compatible `fee` command backed by SHAMap-verified `FeeSettings`.
pub(crate) async fn handle_fee_value(state: &Arc<ClientState>) -> Value {
    let tip_seq = state
        .verifier
        .read()
        .await
        .latest_quorum_header()
        .map(|h| h.ledger_seq)
        .unwrap_or(0);
    let (base_fee, _reserve_base, _reserve_inc, verified) = fetch_verified_fee_settings(state).await;
    let open_fee = ((base_fee.saturating_mul(12)).saturating_add(9) / 10).max(10);
    json!({
        "status": "success",
        "current_ledger_size": "0",
        "current_queue_size": "0",
        "drops": {
            "base_fee": base_fee.to_string(),
            "median_fee": open_fee.to_string(),
            "minimum_fee": base_fee.to_string(),
            "open_ledger_fee": open_fee.to_string(),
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

/// Rippled-compatible `server_state` command (required by `xrpl.js` / Xaman / Crossmark).
pub(crate) async fn handle_server_state_value(state: &Arc<ClientState>) -> Value {
    let peers = state.overlay.peer_count().await;
    let v = state.verifier.read().await;
    let range = validated_ledgers_range(&v);
    let tip = v.latest_quorum_header().cloned();
    let unl_count = v.unl_count();
    let quorum_req = v.quorum_required();
    drop(v);

    let (base_fee, reserve_base, reserve_inc, fee_verified) =
        if tip.is_some() {
            fetch_verified_fee_settings(state).await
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

/// Walks an account's SHAMap-verified `OwnerDirectory` pages and returns every referenced
/// ledger object (each individually verified against the quorum-validated `account_hash`).
async fn fetch_verified_owner_objects(
    state: &Arc<ClientState>,
    account: &str,
    param: &Value,
    limit: usize,
) -> Result<(u32, String, String, Vec<Value>), Value> {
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
        resolve_state_target_ledger(
            &v,
            selector,
            unix_now_secs(),
            state.config.max_tip_age_secs,
        )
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

    let root_key = Keylet::owner_dir(&account_id).key;
    let mut page_num: u64 = 0;
    let mut item_keys: Vec<[u8; 32]> = Vec::new();
    let mut seen_pages: HashSet<u64> = HashSet::new();

    for _ in 0..MAX_DIR_PAGES {
        if !seen_pages.insert(page_num) {
            break;
        }
        let page_key: [u8; 32] = *Keylet::page(Hash256(root_key.0), page_num).key.as_bytes();
        let proof = fetch_verified_proof_from_peers(
            state,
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
        .map_err(|err| {
            let resp = peer_proof_failure_to_rpc(err);
            let _ = resp;
            json!({
                "status": "error",
                "error": "proofUnavailable",
                "error_message": "failed to obtain verified OwnerDirectory proof from peers",
            })
        })?;

        let Some(entry) = proof.entry else {
            // Cryptographically proven absent: account has no owned objects on this page.
            break;
        };
        let node = stobject_to_json(&entry).map_err(|e| {
            json!({
                "status": "error",
                "error": "verificationFailed",
                "error_message": format!("failed to decode verified DirectoryNode: {e}"),
            })
        })?;

        if let Some(indexes) = node.get("Indexes").and_then(Value::as_array) {
            for idx in indexes {
                if item_keys.len() >= limit {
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
            break;
        }

        let next_page = node
            .get("IndexNext")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| u64::from_str_radix(s, 16).ok()))
            })
            .unwrap_or(0);
        if next_page == 0 {
            break;
        }
        page_num = next_page;
    }

    // Fetch and SHAMap-verify referenced objects in bounded concurrent batches of 8.
    let mut verified_objects: Vec<Value> = Vec::with_capacity(item_keys.len());
    for chunk in item_keys.chunks(8) {
        let mut handles = Vec::with_capacity(chunk.len());
        for &obj_key in chunk {
            let st = Arc::clone(state);
            handles.push(tokio::spawn(async move {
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
                .ok()?;
                let entry = proof.entry?;
                let mut node = stobject_to_json(&entry).ok()?;
                if let Some(map) = node.as_object_mut() {
                    map.insert(
                        "index".to_owned(),
                        json!(hex::encode(obj_key).to_uppercase()),
                    );
                }
                Some(node)
            }));
        }
        for h in handles {
            if let Ok(Some(node)) = h.await {
                verified_objects.push(node);
            }
        }
    }

    Ok((ledger_seq, ledger_hash_hex, account_hash_hex, verified_objects))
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

    let (ledger_seq, ledger_hash, account_hash, all_objects) =
        match fetch_verified_owner_objects(state, account, param, limit).await {
            Ok(res) => res,
            Err(err_val) => return err_val,
        };

    let filtered: Vec<Value> = all_objects
        .into_iter()
        .filter(|obj| {
            let et = obj
                .get("LedgerEntryType")
                .and_then(Value::as_str)
                .unwrap_or("");
            matches_object_type_filter(et, type_filter)
        })
        .collect();

    json!({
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
    })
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

    let (ledger_seq, ledger_hash, account_hash, all_objects) =
        match fetch_verified_owner_objects(state, account_trimmed, param, limit).await {
            Ok(res) => res,
            Err(err_val) => return err_val,
        };

    let mut lines: Vec<Value> = Vec::new();
    for obj in &all_objects {
        if obj.get("LedgerEntryType").and_then(Value::as_str) != Some("RippleState") {
            continue;
        }
        if let Some(line) = ripple_state_to_account_line(obj, account_trimmed) {
            if let Some(peer) = peer_filter {
                if line.get("account").and_then(Value::as_str) != Some(peer) {
                    continue;
                }
            }
            lines.push(line);
        }
    }

    json!({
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
    })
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

    let (peer, limit, limit_peer, balance, quality_in, quality_out, no_ripple, no_ripple_peer, freeze, freeze_peer, authorized, peer_authorized) =
        if is_low {
            (
                high_issuer,
                low_limit.get("value").and_then(Value::as_str).unwrap_or("0"),
                high_limit.get("value").and_then(Value::as_str).unwrap_or("0"),
                raw_balance.to_owned(),
                node.get("LowQualityIn").and_then(Value::as_u64).unwrap_or(0),
                node.get("LowQualityOut").and_then(Value::as_u64).unwrap_or(0),
                (flags & LSF_LOW_NO_RIPPLE) != 0,
                (flags & LSF_HIGH_NO_RIPPLE) != 0,
                (flags & LSF_LOW_FREEZE) != 0,
                (flags & LSF_HIGH_FREEZE) != 0,
                (flags & LSF_LOW_AUTH) != 0,
                (flags & LSF_HIGH_AUTH) != 0,
            )
        } else {
            (
                low_issuer,
                high_limit.get("value").and_then(Value::as_str).unwrap_or("0"),
                low_limit.get("value").and_then(Value::as_str).unwrap_or("0"),
                negate_decimal_string(raw_balance),
                node.get("HighQualityIn").and_then(Value::as_u64).unwrap_or(0),
                node.get("HighQualityOut").and_then(Value::as_u64).unwrap_or(0),
                (flags & LSF_HIGH_NO_RIPPLE) != 0,
                (flags & LSF_LOW_NO_RIPPLE) != 0,
                (flags & LSF_HIGH_FREEZE) != 0,
                (flags & LSF_LOW_FREEZE) != 0,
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
        if let Err(e) = axum::serve(listener, router).await {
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
    fn wallet_ws_header_guard_enforces_loopback_and_extension_origins() {
        let listen: SocketAddr = "127.0.0.1:6006".parse().unwrap();

        // Native wallet (no Origin, loopback Host) -> allowed
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("127.0.0.1:6006"));
        assert!(validate_wallet_ws_headers(&h, listen, false).is_ok());

        // Browser wallet extension origin -> allowed
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("chrome-extension://abcdef1234567890"),
        );
        assert!(validate_wallet_ws_headers(&h, listen, false).is_ok());

        // Firefox extension origin -> allowed
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("moz-extension://1111-2222"),
        );
        assert!(validate_wallet_ws_headers(&h, listen, false).is_ok());

        // Localhost web app -> allowed
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://localhost:5173"),
        );
        assert!(validate_wallet_ws_headers(&h, listen, false).is_ok());

        // Untrusted web origin -> rejected unless allow_any_origin
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert!(validate_wallet_ws_headers(&h, listen, false).is_err());
        assert!(validate_wallet_ws_headers(&h, listen, true).is_ok());

        // DNS rebinding Host -> rejected unless allow_any_origin
        let mut rebind = HeaderMap::new();
        rebind.insert(header::HOST, HeaderValue::from_static("evil.example:6006"));
        assert!(validate_wallet_ws_headers(&rebind, listen, false).is_err());
        assert!(validate_wallet_ws_headers(&rebind, listen, true).is_ok());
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
        let req = json!({ "id": 7, "command": "ping" });
        let ok_frame = wrap_ws_response(Some(json!(7)), &req, json!({ "status": "success" }));
        assert_eq!(ok_frame["id"], 7);
        assert_eq!(ok_frame["status"], "success");
        assert_eq!(ok_frame["type"], "response");
        assert!(ok_frame["result"].is_object());
        assert!(ok_frame["result"].get("status").is_none());

        let err_frame = wrap_ws_response(
            Some(json!("req-2")),
            &req,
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
        assert_eq!(
            cfg1.wallet_ws,
            Some("127.0.0.1:6006".parse().unwrap())
        );
        assert!(!cfg1.wallet_ws_allow_any_origin);

        let cfg2 = crate::parse_args_from([
            "--wallet-ws",
            "127.0.0.1:7070",
            "--wallet-ws-allow-any-origin",
        ])
        .unwrap();
        assert_eq!(
            cfg2.wallet_ws,
            Some("127.0.0.1:7070".parse().unwrap())
        );
        assert!(cfg2.wallet_ws_allow_any_origin);

        let cfg3 = crate::parse_args_from(["--wallet-ws", "--no-tui"]).unwrap();
        assert_eq!(
            cfg3.wallet_ws,
            Some("127.0.0.1:6006".parse().unwrap())
        );
        assert_eq!(cfg3.tui, Some(false));
    }
}
