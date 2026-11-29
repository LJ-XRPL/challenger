//! Zero-dependency Tokio HTTP/1.1 JSON-RPC, Telemetry, Prometheus Metrics, and Web Dashboard server (`[port_rpc_admin_local]`).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::dashboard::DASHBOARD_HTML;
use crate::error::{RpcError, ValidatorError};
use crate::node::ValidatorHandle;
use crate::telemetry::render_prometheus_metrics;

const MAX_RPC_HEADER_BYTES: usize = 64 * 1024;
const MAX_RPC_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_RPC_CONNECTIONS: usize = 64;
const RPC_READ_TIMEOUT: Duration = Duration::from_secs(5);
const RPC_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const DASHBOARD_CSP: &str =
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self';";

// Parse once at bind time. A bare address is a single host, including 0.0.0.0.
fn parse_admin_network(entry: &str) -> Result<(IpAddr, u8), ValidatorError> {
    let invalid = || ValidatorError::Config(format!("invalid RPC admin address or CIDR `{entry}`"));
    let (host, prefix) = entry
        .split_once('/')
        .map_or((entry, None), |(host, prefix)| (host, Some(prefix)));
    let ip: IpAddr = host.parse().map_err(|_| invalid())?;
    let bits = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(prefix) => prefix
            .parse::<u8>()
            .ok()
            .filter(|n| *n <= bits)
            .ok_or_else(invalid)?,
        None => bits,
    };
    Ok((ip, prefix))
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
    let connections = Arc::new(Semaphore::new(MAX_RPC_CONNECTIONS));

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
                            let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
                                continue;
                            };
                            let is_admin = is_rpc_admin(peer.ip(), &admin);
                            let h = handle.clone();
                            let mut conn_shutdown = shutdown_rx.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                tokio::select! {
                                    biased;
                                    _ = conn_shutdown.changed() => {}
                                    () = handle_http_connection(stream, h, is_admin) => {}
                                }
                            });
                        }
                        Err(e) => {
                            debug!(error = %e, "RPC accept error");
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok((local_addr, task))
}

async fn handle_http_connection(mut stream: TcpStream, handle: ValidatorHandle, is_admin: bool) {
    let req = match tokio::time::timeout(RPC_READ_TIMEOUT, read_http_request(&mut stream)).await {
        Ok(Ok(r)) => r,
        Err(_) => return,
        Ok(Err((status, reason, msg))) => {
            let _ = write_http_response(
                &mut stream,
                status,
                reason,
                "application/json; charset=utf-8",
                None,
                msg.as_bytes(),
            )
            .await;
            return;
        }
    };

    if req.method.eq_ignore_ascii_case("GET") {
        let path = req.path.split('?').next().unwrap_or("/");
        match path {
            "/" | "/dashboard" => {
                let _ = write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    "text/html; charset=utf-8",
                    Some(DASHBOARD_CSP),
                    DASHBOARD_HTML.as_bytes(),
                )
                .await;
            }
            "/api/events" => {
                serve_telemetry_sse(&mut stream, &handle).await;
            }
            "/api/telemetry" => {
                let force_live = req.path.contains("live=1") || req.path.contains("verbose=1");
                if !force_live {
                    if let Some(cached) = handle.cached_telemetry() {
                        let _ = write_http_response(
                            &mut stream,
                            200,
                            "OK",
                            "application/json; charset=utf-8",
                            None,
                            &cached.json_bytes,
                        )
                        .await;
                        return;
                    }
                }
                match handle.telemetry().await {
                    Ok(snap) => {
                        let bytes = serde_json::to_vec(&snap).unwrap_or_else(|_| {
                            br#"{"error":"telemetry serialization failed"}"#.to_vec()
                        });
                        let _ = write_http_response(
                            &mut stream,
                            200,
                            "OK",
                            "application/json; charset=utf-8",
                            None,
                            &bytes,
                        )
                        .await;
                    }
                    Err(err) => {
                        let bytes = serde_json::to_vec(&err.into_envelope()).unwrap_or_default();
                        let _ = write_http_response(
                            &mut stream,
                            503,
                            "Service Unavailable",
                            "application/json; charset=utf-8",
                            None,
                            &bytes,
                        )
                        .await;
                    }
                }
            }
            "/metrics" => {
                if let Some(cached) = handle.cached_telemetry() {
                    let _ = write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        "text/plain; version=0.0.4; charset=utf-8",
                        None,
                        &cached.prometheus_bytes,
                    )
                    .await;
                    return;
                }
                match handle.telemetry().await {
                    Ok(snap) => {
                        let text = render_prometheus_metrics(&snap);
                        let _ = write_http_response(
                            &mut stream,
                            200,
                            "OK",
                            "text/plain; version=0.0.4; charset=utf-8",
                            None,
                            text.as_bytes(),
                        )
                        .await;
                    }
                    Err(err) => {
                        let _ = write_http_response(
                            &mut stream,
                            503,
                            "Service Unavailable",
                            "text/plain; charset=utf-8",
                            None,
                            err.message.as_bytes(),
                        )
                        .await;
                    }
                }
            }
            _ => {
                let bytes = serde_json::to_vec(&json!({
                    "error": "not_found",
                    "path": path,
                }))
                .unwrap_or_default();
                let _ = write_http_response(
                    &mut stream,
                    404,
                    "Not Found",
                    "application/json; charset=utf-8",
                    None,
                    &bytes,
                )
                .await;
            }
        }
        return;
    }

    if !req.method.eq_ignore_ascii_case("POST") {
        let env = RpcError::bad_syntax("Only HTTP GET and POST are supported.").into_envelope();
        let bytes = serde_json::to_vec(&env).unwrap_or_default();
        let _ = write_http_response(
            &mut stream,
            405,
            "Method Not Allowed",
            "application/json; charset=utf-8",
            None,
            &bytes,
        )
        .await;
        return;
    }

    let envelope = process_json_rpc_request(&req.body, &handle, is_admin).await;
    let resp_bytes = serde_json::to_vec(&envelope).unwrap_or_else(|_| {
        br#"{"result":{"status":"error","error":"internal","error_message":"serialize failed"}}"#
            .to_vec()
    });
    let _ = write_http_response(
        &mut stream,
        200,
        "OK",
        "application/json",
        None,
        &resp_bytes,
    )
    .await;
}

/// Parses and dispatches an unprivileged JSON-RPC payload.
pub async fn process_json_rpc_payload(body: &[u8], handle: &ValidatorHandle) -> Value {
    process_json_rpc_request(body, handle, false).await
}

async fn process_json_rpc_request(body: &[u8], handle: &ValidatorHandle, is_admin: bool) -> Value {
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
    let Some(method) = method_val.as_str() else {
        return RpcError::bad_syntax("Field 'method' must be a string.").into_envelope();
    };
    if method.is_empty() {
        return RpcError::command_missing("Missing command entry.").into_envelope();
    }

    let params = match obj.get("params") {
        None | Some(Value::Null) => json!({}),
        Some(Value::Array(arr)) => {
            if arr.is_empty() {
                json!({})
            } else if arr.len() == 1 && arr[0].is_object() {
                arr[0].clone()
            } else {
                return RpcError::invalid_params(
                    "Field 'params' must be an array containing a single JSON object.",
                )
                .into_envelope();
            }
        }
        Some(Value::Object(_)) => obj["params"].clone(),
        Some(_) => {
            return RpcError::invalid_params("Field 'params' must be an array or object.")
                .into_envelope();
        }
    };

    if !is_admin && matches!(method, "submit" | "feature" | "consensus_info") {
        return RpcError::no_permission("RPC admin access required.").into_envelope();
    }
    match handle.call_rpc(method, params).await {
        Ok(result) => json!({ "result": result }),
        Err(err) => err.into_envelope(),
    }
}

struct HttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> Result<HttpRequest, (u16, &'static str, String)> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end;

    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() >= MAX_RPC_HEADER_BYTES {
            return Err((
                431,
                "Request Header Fields Too Large",
                "headers too large".to_owned(),
            ));
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| (400, "Bad Request", e.to_string()))?;
        if n == 0 {
            return Err((400, "Bad Request", "unexpected EOF".to_owned()));
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let header_text = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| (400, "Bad Request", "invalid UTF-8 headers".to_owned()))?;
    let mut lines = header_text.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| (400, "Bad Request", "empty request".to_owned()))?;
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts
        .next()
        .ok_or_else(|| (400, "Bad Request", "missing HTTP method".to_owned()))?
        .to_owned();
    let path = req_parts.next().unwrap_or("/").to_owned();

    let mut content_len: usize = 0;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| (400, "Bad Request", "invalid Content-Length".to_owned()))?;
            }
        }
    }

    if content_len > MAX_RPC_BODY_BYTES {
        return Err((413, "Payload Too Large", "body too large".to_owned()));
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let need = (content_len - body.len()).min(chunk.len());
        let n = stream
            .read(&mut chunk[..need])
            .await
            .map_err(|e| (400, "Bad Request", e.to_string()))?;
        if n == 0 {
            return Err((400, "Bad Request", "truncated HTTP body".to_owned()));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);

    Ok(HttpRequest { method, path, body })
}

async fn serve_telemetry_sse(stream: &mut TcpStream, handle: &ValidatorHandle) {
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
    // Push the latest cached snapshot immediately if available; otherwise fetch once.
    let initial = rx.borrow_and_update().clone();
    if let Some(cached) = initial {
        if write_sse_json(stream, &cached.json_bytes).await.is_err() {
            return;
        }
    } else if let Ok(snap) = handle.telemetry().await {
        if let Ok(bytes) = serde_json::to_vec(&snap) {
            if write_sse_json(stream, &bytes).await.is_err() {
                return;
            }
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

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    csp: Option<&str>,
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
    );
    if let Some(policy) = csp {
        head.push_str("Content-Security-Policy: ");
        head.push_str(policy);
        head.push_str("\r\n");
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    tokio::time::timeout(RPC_WRITE_TIMEOUT, async {
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.flush().await
    })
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

    async fn raw_http_call(addr: SocketAddr, req_str: &str) -> (String, String) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(req_str.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8(resp).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        (head.to_owned(), body.to_owned())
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
        for _ in 0..MAX_RPC_CONNECTIONS {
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
            .write_all(b"GET /dashboard HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        held[0].read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 OK"));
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
                &format!("GET {path} HTTP/1.1\r\nHost: hermes\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert!(head.starts_with("HTTP/1.1 200 OK"), "head={head}");
            assert!(head.contains("Content-Type: text/html; charset=utf-8"));
            assert!(head.contains("Content-Security-Policy:"));
            assert!(head.contains("X-Content-Type-Options: nosniff"));
            assert!(body.contains("#141414"));
            assert!(body.contains("#21E46B"));
            assert!(body.contains("viewBox=\"0 0 211 180\""));
            assert!(!body.contains("https://"));
            assert!(!body.contains("http://"));
            assert!(!body.contains("innerHTML"));
        }

        // 2. GET /api/telemetry returns complete JSON snapshot without secrets
        let (t_head, t_body) = raw_http_call(
            rpc_addr,
            "GET /api/telemetry?verbose=1 HTTP/1.1\r\nHost: hermes\r\nConnection: close\r\n\r\n",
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
        assert_eq!(tel["nodestore"]["backend"], "FileNodeStore");
        assert!(tel["nodestore"]["object_count"].as_u64().unwrap() > 0);
        assert!(tel["overlay"]["message_counters"]["rx"]
            .get("mtPING")
            .is_some());

        // 3. GET /metrics returns Prometheus 0.0.4 text format
        let (m_head, m_body) = raw_http_call(
            rpc_addr,
            "GET /metrics HTTP/1.1\r\nHost: hermes\r\nConnection: close\r\n\r\n",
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
                .write_all(b"GET /api/events HTTP/1.1\r\nHost: hermes\r\nAccept: text/event-stream\r\n\r\n")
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
            "GET /unknown HTTP/1.1\r\nHost: hermes\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(nf_head.starts_with("HTTP/1.1 404 Not Found"));

        let (put_head, _) = raw_http_call(
            rpc_addr,
            "PUT / HTTP/1.1\r\nHost: hermes\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(put_head.starts_with("HTTP/1.1 405 Method Not Allowed"));

        let rpc_req_body = r#"{"method":"server_info","params":[{}]}"#;
        let (post_head, post_body) = raw_http_call(
            rpc_addr,
            &format!(
                "POST / HTTP/1.1\r\nHost: hermes\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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
}
