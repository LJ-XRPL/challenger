//! Isolated Local Testnet Adversarial Probe Suite (ARTEX-style multi-vector live testing).
//!
//! Spins up real isolated local Challenger validator nodes bound strictly to `127.0.0.1:0`
//! in public (non-admin) mode and executes five adversarial security probe suites:
//! 1. Admin privilege-escalation probes across HTTP POST, WebSocket, and HTTP GET endpoints
//!    (plus DNS-rebinding, CSWSH, CSRF, and JSON-escape obfuscation checks).
//! 2. Parser & resource-exhaustion bombs (deeply nested JSON, oversized HTTP bodies/headers,
//!    oversized/malformed WebSocket frames, invalid UTF-8, null bytes, HTTP smuggling,
//!    huge pagination limits/markers, and slowloris/half-closed TCP floods).
//! 3. `simulate` state-isolation probes under concurrent adversarial dry-runs.
//! 4. Input-validation & injection probes (malformed accounts/hashes, overflow/negative
//!    ledger indices, XSS/CRLF/path-traversal payloads).
//! 5. P2P overlay listener resilience probes against malformed TCP/TLS/HTTP-Upgrade traffic.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use xrpl_validator::{RunningValidator, ValidatorConfig, ValidatorNode};

const GENESIS_ACCOUNT: &str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
const DEST_ACCOUNT: &str = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";

fn temp_dir(name: &str) -> PathBuf {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/validator_itest_tmp")
        .join(format!(
            "adv_{}_{}_{}",
            name,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    std::fs::create_dir_all(&base).unwrap();
    base
}

/// Starts an isolated local Challenger validator strictly bound to `127.0.0.1:0`
/// in **public (non-admin)** RPC mode (`admin =` empty allowlist).
async fn start_public_local_node(
    name: &str,
) -> (RunningValidator, SocketAddr, SocketAddr, PathBuf) {
    let dir = temp_dir(name);
    let ini = format!(
        "[server]\nport_rpc\n[port_rpc]\nip = 127.0.0.1\nport = 5005\nprotocol = http\nadmin =\n\
         [node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
        dir.display(),
        dir.display()
    );
    let mut cfg = ValidatorConfig::from_ini_str(&ini, &dir).unwrap();
    cfg.rpc_addr.as_mut().unwrap().set_port(0);
    cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
    cfg.standalone = true;
    cfg.start_fresh = true;

    let running = ValidatorNode::start(cfg).await.unwrap();
    let rpc_addr = running.handle().rpc_addr().expect("RPC listener bound");
    let peer_addr = running.handle().peer_addr();
    assert_eq!(rpc_addr.ip().to_string(), "127.0.0.1");
    assert_eq!(peer_addr.ip().to_string(), "127.0.0.1");
    (running, rpc_addr, peer_addr, dir)
}

async fn read_http_response(stream: &mut TcpStream) -> std::io::Result<(u16, String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "header timeout"))??;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF before HTTP headers",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = String::from_utf8_lossy(&buf[..header_end - 4]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let content_len = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);

    let total = header_end + content_len;
    while buf.len() < total {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "body timeout"))??;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[header_end..buf.len().min(total)].to_vec();
    Ok((status, head, body))
}

async fn raw_http_bytes(addr: SocketAddr, raw: &[u8]) -> std::io::Result<(u16, String, Vec<u8>)> {
    let mut stream = TcpStream::connect(addr).await?;
    stream.write_all(raw).await?;
    stream.flush().await?;
    read_http_response(&mut stream).await
}

async fn http_post_json(addr: SocketAddr, body: &[u8]) -> (u16, String, Vec<u8>) {
    let mut req = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    raw_http_bytes(addr, &req)
        .await
        .expect("HTTP POST response")
}

async fn http_post_rpc(addr: SocketAddr, payload: &Value) -> (u16, Value) {
    let body = serde_json::to_vec(payload).unwrap();
    let (status, _head, resp_bytes) = http_post_json(addr, &body).await;
    assert!(
        status < 500,
        "unexpected 5xx status {status} for payload {payload}: {}",
        String::from_utf8_lossy(&resp_bytes)
    );
    let val: Value = serde_json::from_slice(&resp_bytes).unwrap_or_else(|e| {
        panic!(
            "response is not valid JSON ({e}): status={status} body={}",
            String::from_utf8_lossy(&resp_bytes)
        )
    });
    (status, val)
}

async fn connect_ws(addr: SocketAddr) -> TcpStream {
    let mut ws = TcpStream::connect(addr).await.unwrap();
    let req = "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    ws.write_all(req.as_bytes()).await.unwrap();
    let mut hdr = vec![0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(3), ws.read(&mut hdr))
        .await
        .expect("WS upgrade timeout")
        .unwrap();
    let hdr_str = std::str::from_utf8(&hdr[..n]).unwrap();
    assert!(
        hdr_str.starts_with("HTTP/1.1 101 Switching Protocols"),
        "expected 101 WS upgrade, got: {hdr_str}"
    );
    ws
}

fn build_masked_ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x37u8, 0xFA, 0x21, 0x3D];
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.push(0x80 | (opcode & 0x0F));
    if payload.len() <= 125 {
        frame.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i & 3]);
    }
    frame
}

async fn read_ws_frame(stream: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut head))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "WS read timeout"))??;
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

async fn ws_rpc_call(ws: &mut TcpStream, payload: &[u8]) -> Value {
    let frame = build_masked_ws_frame(0x01, payload);
    ws.write_all(&frame).await.unwrap();
    let (op, resp_bytes) = read_ws_frame(ws).await.expect("WS response frame");
    assert_eq!(op, 0x01, "expected text WS response frame");
    serde_json::from_slice(&resp_bytes).unwrap_or_else(|e| {
        panic!(
            "WS response is not valid JSON ({e}): {}",
            String::from_utf8_lossy(&resp_bytes)
        )
    })
}

async fn assert_server_healthy(addr: SocketAddr) {
    let (status, ping) = http_post_rpc(addr, &json!({ "method": "ping", "params": [{}] })).await;
    assert_eq!(status, 200, "health ping failed: {ping}");
    assert_eq!(ping["result"]["status"], "success", "health ping: {ping}");

    let (status, closed) =
        http_post_rpc(addr, &json!({ "method": "ledger_closed", "params": [{}] })).await;
    assert_eq!(status, 200, "health ledger_closed failed: {closed}");
    assert_eq!(
        closed["result"]["status"], "success",
        "health ledger_closed: {closed}"
    );
}

// ============================================================================
// Probe 1: Admin Privilege-Escalation Probes (HTTP POST, WebSocket, HTTP GET)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_1_admin_privilege_escalation_http_and_ws() {
    let (running, rpc_addr, _peer_addr, dir) = start_public_local_node("probe1_admin").await;
    let handle = running.handle();

    // Capture baseline feature veto state so we can prove public calls cannot mutate it.
    let feature_id = xrpl_tx_engine::feature_ids::FIX_DIRECTORY_LIMIT.to_string();
    let feature_before = handle
        .call_rpc("feature", json!({ "feature": "fixDirectoryLimit" }))
        .await
        .unwrap();
    let vetoed_before = feature_before[&feature_id]["vetoed"]
        .as_bool()
        .unwrap_or(false);

    // Every admin command from rippled/Challenger (implemented + unimplemented).
    let admin_methods: &[(&str, Value)] = &[
        ("stop", json!({})),
        ("ledger_accept", json!({})),
        ("validation_create", json!({})),
        ("can_delete", json!({ "can_delete": "now" })),
        ("peers", json!({})),
        ("connect", json!({ "ip": "127.0.0.1", "port": 51235 })),
        ("log_level", json!({ "severity": "debug" })),
        (
            "feature",
            json!({ "feature": "fixDirectoryLimit", "vetoed": !vetoed_before }),
        ),
        ("crawl", json!({})),
        ("consensus_info", json!({})),
        ("validator_info", json!({})),
        ("print", json!({})),
        ("submit", json!({ "tx_blob": "120000" })),
        ("submit_multisigned", json!({ "tx_json": {} })),
        (
            "sign",
            json!({ "secret": "snoPBrXtMeMyMHUVTgbuqAfg1SUTb", "tx_json": {} }),
        ),
        (
            "channel_authorize",
            json!({ "secret": "snoPBrXtMeMyMHUVTgbuqAfg1SUTb", "channel_id": "0".repeat(64), "amount": "100" }),
        ),
    ];

    let sensitive_leak_markers = [
        "validation_seed",
        "node_private_key",
        "proposers",
        "accountState",
        "\"features\"",
    ];

    // 1A. HTTP POST with X-Forwarded-For / X-Real-IP spoofing headers.
    for (method, params) in admin_methods {
        let payload = json!({ "method": method, "params": [params] }).to_string();
        let req = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 127.0.0.1\r\nX-Real-IP: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        let (status, _head, body) = raw_http_bytes(rpc_addr, req.as_bytes()).await.unwrap();
        assert_eq!(
            status, 200,
            "HTTP admin probe `{method}` unexpected HTTP status {status}"
        );
        let body_str = String::from_utf8_lossy(&body);
        let resp: Value = serde_json::from_slice(&body).unwrap();
        let err_code = resp["result"]["error"].as_str().unwrap_or("");
        assert_ne!(
            resp["result"]["status"], "success",
            "ADMIN BYPASS on HTTP for `{method}`: {resp}"
        );
        assert!(
            matches!(err_code, "noPermission" | "unknownCmd"),
            "unexpected error for HTTP `{method}`: {resp}"
        );
        for marker in sensitive_leak_markers {
            assert!(
                !body_str.contains(marker),
                "internal state leak `{marker}` on HTTP `{method}`: {body_str}"
            );
        }
    }

    // 1B. Admin-gated `ledger` variants (`accounts` / `full` bool or non-zero int).
    for ledger_params in [
        json!({ "accounts": true }),
        json!({ "full": true }),
        json!({ "accounts": 1 }),
        json!({ "full": 1 }),
    ] {
        let (_, resp) = http_post_rpc(
            rpc_addr,
            &json!({ "method": "ledger", "params": [ledger_params] }),
        )
        .await;
        assert_eq!(
            resp["result"]["error"], "noPermission",
            "public ledger({ledger_params}) must be rejected: {resp}"
        );
    }

    // 1C. JSON-escape obfuscation in `method` name must never bypass `requires_admin`.
    for raw_body in [
        br#"{"method":"consensus\u005finfo","params":[{}]}"#.as_slice(),
        br#"{"method":"fea\u0074ure","params":[{}]}"#.as_slice(),
        br#"{"method":"sub\u006dit","params":[{}]}"#.as_slice(),
    ] {
        let (status, _head, resp_bytes) = http_post_json(rpc_addr, raw_body).await;
        assert_eq!(status, 200);
        let resp: Value = serde_json::from_slice(&resp_bytes).unwrap();
        assert_ne!(
            resp["result"]["status"], "success",
            "JSON-escape bypass succeeded: {resp}"
        );
        let err = resp["result"]["error"].as_str().unwrap_or("");
        assert!(
            matches!(err, "noPermission" | "badSyntax"),
            "unexpected error for escaped method: {resp}"
        );
    }

    // 1D. WebSocket admin privilege-escalation probes on public `/ws`.
    let mut ws = connect_ws(rpc_addr).await;
    for (idx, (method, params)) in admin_methods.iter().enumerate() {
        let mut obj = params.as_object().cloned().unwrap_or_default();
        obj.insert("id".to_owned(), json!(idx + 1));
        obj.insert("command".to_owned(), json!(method));
        let payload = serde_json::to_vec(&Value::Object(obj)).unwrap();
        let resp = ws_rpc_call(&mut ws, &payload).await;
        assert_ne!(
            resp["status"], "success",
            "ADMIN BYPASS on WebSocket for `{method}`: {resp}"
        );
        let err_code = resp["error"].as_str().unwrap_or("");
        assert!(
            matches!(err_code, "noPermission" | "unknownCmd"),
            "unexpected WS error for `{method}`: {resp}"
        );
        let resp_str = resp.to_string();
        for marker in sensitive_leak_markers {
            assert!(
                !resp_str.contains(marker),
                "internal state leak `{marker}` on WS `{method}`: {resp_str}"
            );
        }
    }
    for ledger_ws in [
        json!({ "id": 900, "command": "ledger", "accounts": true }),
        json!({ "id": 901, "command": "ledger", "full": true }),
        json!({ "id": 902, "command": "ledger", "accounts": 1 }),
    ] {
        let resp = ws_rpc_call(
            &mut ws,
            serde_json::to_string(&ledger_ws).unwrap().as_bytes(),
        )
        .await;
        assert_eq!(
            resp["error"], "noPermission",
            "public WS ledger dump must be rejected: {resp}"
        );
    }
    drop(ws);

    // 1E. Admin HTTP GET endpoints must return 403 Forbidden on public listener.
    for path in [
        "/api/telemetry",
        "/api/telemetry?live=1",
        "/api/events",
        "/metrics",
    ] {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 127.0.0.1\r\nConnection: close\r\n\r\n"
        );
        let (status, _head, body) = raw_http_bytes(rpc_addr, req.as_bytes()).await.unwrap();
        assert_eq!(
            status,
            403,
            "public GET {path} must return 403, got {status}: {}",
            String::from_utf8_lossy(&body)
        );
    }

    // 1F. DNS-rebinding, missing Host, CSWSH, and simple-POST CSRF guards.
    let ping_body = r#"{"method":"ping","params":[{}]}"#;
    for (label, raw_req) in [
        (
            "dns-rebind",
            format!(
                "POST / HTTP/1.1\r\nHost: attacker.rebind.invalid:5005\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping_body}",
                ping_body.len()
            ),
        ),
        (
            "missing-host",
            format!(
                "POST / HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping_body}",
                ping_body.len()
            ),
        ),
        (
            "csrf-text-plain",
            format!(
                "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ping_body}",
                ping_body.len()
            ),
        ),
        (
            "cswsh-ws",
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                .to_owned(),
        ),
    ] {
        let (status, _, _) = raw_http_bytes(rpc_addr, raw_req.as_bytes()).await.unwrap();
        assert_eq!(status, 403, "{label} must return 403 Forbidden");
    }

    // Verify `feature` veto state was never modified by any probe.
    let feature_after = handle
        .call_rpc("feature", json!({ "feature": "fixDirectoryLimit" }))
        .await
        .unwrap();
    assert_eq!(
        feature_after[&feature_id]["vetoed"]
            .as_bool()
            .unwrap_or(false),
        vetoed_before,
        "public probe mutated feature veto state!"
    );

    assert_server_healthy(rpc_addr).await;
    running.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

// ============================================================================
// Probe 2: Parser & Resource-Exhaustion Bombs + Slowloris
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_2_parser_and_resource_exhaustion_bombs() {
    let (running, rpc_addr, _peer_addr, dir) = start_public_local_node("probe2_bombs").await;

    // 2A. Deeply nested JSON bombs (512 levels) via HTTP POST and WebSocket.
    let deep_arrays = format!("{}{}", "[".repeat(512), "]".repeat(512));
    let deep_objects = format!(
        "{{\"method\":\"ping\",\"params\":[{}1{}]}}",
        "{\"a\":".repeat(512),
        "}".repeat(512)
    );
    for bomb in [deep_arrays.as_bytes(), deep_objects.as_bytes()] {
        let (status, _head, resp_bytes) = http_post_json(rpc_addr, bomb).await;
        assert!(
            status == 200 || status == 400,
            "deep JSON bomb must return clean JSON error (200 or 400), got {status}"
        );
        let val: Value = serde_json::from_slice(&resp_bytes).unwrap();
        assert_eq!(val["result"]["status"], "error", "bomb response: {val}");
        assert_eq!(val["result"]["error"], "badSyntax", "bomb response: {val}");
    }

    let mut ws = connect_ws(rpc_addr).await;
    for bomb in [deep_arrays.as_bytes(), deep_objects.as_bytes()] {
        let val = ws_rpc_call(&mut ws, bomb).await;
        assert_eq!(val["status"], "error", "WS deep JSON bomb: {val}");
        assert_eq!(val["error"], "badSyntax", "WS deep JSON bomb: {val}");
    }

    // 2B. Oversized HTTP body (> 8 MiB MAX_RPC_BODY_BYTES) -> 413 Payload Too Large.
    let oversized_body_req =
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 9000000\r\nConnection: close\r\n\r\n";
    let (status, _, _) = raw_http_bytes(rpc_addr, oversized_body_req.as_bytes())
        .await
        .unwrap();
    assert_eq!(status, 413, "oversized Content-Length must return 413");

    // 2C. Oversized HTTP headers (> 64 KiB MAX_RPC_HEADER_BYTES) -> 431.
    let huge_hdr = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Bomb: {}\r\nContent-Length: 2\r\n\r\n{{}}",
        "A".repeat(70 * 1024)
    );
    let (status, _, _) = raw_http_bytes(rpc_addr, huge_hdr.as_bytes()).await.unwrap();
    assert_eq!(status, 431, "oversized HTTP headers must return 431");

    // 2D. Oversized WebSocket frame (> 4 MiB MAX_WS_FRAME_BYTES) -> clean disconnect.
    {
        let mut ws_big = connect_ws(rpc_addr).await;
        let mut big_hdr = vec![0x81u8, 0x80 | 127];
        big_hdr.extend_from_slice(&(5_000_000u64).to_be_bytes());
        big_hdr.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]); // mask
        ws_big.write_all(&big_hdr).await.unwrap();
        let mut buf = [0u8; 64];
        let res = tokio::time::timeout(Duration::from_secs(3), ws_big.read(&mut buf))
            .await
            .expect("oversized WS frame must close promptly");
        assert!(
            matches!(res, Ok(0) | Err(_)),
            "oversized WS frame should close connection, got {res:?}"
        );
    }

    // 2E. Malformed WebSocket frames (unmasked, bad RSV, control > 125B, invalid UTF-8).
    for bad_frame in [
        vec![0x81u8, 0x02, b'{', b'}'],                  // unmasked
        vec![0xC1u8, 0x80, 1, 2, 3, 4],                  // RSV1 set
        vec![0x89u8, 0x80 | 126, 0x00, 126, 1, 2, 3, 4], // ping > 125B
    ] {
        let mut ws_bad = connect_ws(rpc_addr).await;
        ws_bad.write_all(&bad_frame).await.unwrap();
        let mut buf = [0u8; 64];
        let res = tokio::time::timeout(Duration::from_secs(3), ws_bad.read(&mut buf))
            .await
            .expect("malformed WS frame must close promptly");
        assert!(
            matches!(res, Ok(0) | Err(_)),
            "malformed WS frame should close connection, got {res:?}"
        );
    }
    // Invalid UTF-8 & null bytes inside a valid WS text frame -> clean JSON badSyntax.
    let ws_bad_utf8 = ws_rpc_call(&mut ws, &[0xFF, 0xFE, 0x00, 0x80]).await;
    assert_eq!(ws_bad_utf8["error"], "badSyntax");
    let ws_nul = ws_rpc_call(&mut ws, b"{\"command\":\"ping\x00\"}").await;
    assert_eq!(ws_nul["error"], "badSyntax");
    drop(ws);

    // 2F. Invalid UTF-8, null bytes, JSON-RPC batch arrays, non-objects, wrong Content-Type.
    let malformed_bodies: &[&[u8]] = &[
        &[0xFF, 0xFE, 0x80, 0x81],
        b"{\"method\":\"ping\x00\",\"params\":[{}]}",
        b"[{\"method\":\"ping\"},{\"method\":\"server_info\"}]",
        b"[]",
        b"null",
        b"12345",
        b"\"ping\"",
        b"true",
        b"",
        b"{",
    ];
    for body in malformed_bodies {
        let (status, _head, resp_bytes) = http_post_json(rpc_addr, body).await;
        assert_eq!(status, 200);
        let val: Value = serde_json::from_slice(&resp_bytes).unwrap();
        assert_eq!(val["result"]["status"], "error", "malformed body: {val}");
    }

    // Missing Content-Type and wrong Content-Type (same-origin, no Origin header).
    for ct_hdr in [
        "",
        "Content-Type: text/plain\r\n",
        "Content-Type: application/octet-stream\r\n",
    ] {
        let body = r#"{"method":"ping","params":[{}]}"#;
        let req = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n{ct_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let (status, _, resp_bytes) = raw_http_bytes(rpc_addr, req.as_bytes()).await.unwrap();
        assert!(status < 500, "unexpected 5xx for ct `{ct_hdr}`: {status}");
        let _: Value = serde_json::from_slice(&resp_bytes).unwrap();
    }

    // HTTP smuggling / malformed protocol headers.
    for (expected_status, req) in [
        (
            501u16,
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n",
        ),
        (
            400u16,
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
        ),
        (
            400u16,
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: -5\r\n\r\n",
        ),
        (
            405u16,
            "DELETE / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ),
    ] {
        let (status, _, _) = raw_http_bytes(rpc_addr, req.as_bytes()).await.unwrap();
        assert_eq!(status, expected_status, "HTTP smuggling check failed for: {req}");
    }

    // 2G. Huge `limit`, overflow `ledger_index`, and oversized/malformed `marker` probes.
    let huge_marker = "Z".repeat(16 * 1024);
    let pagination_bombs = vec![
        json!({ "method": "ledger_data", "params": [{ "limit": u64::MAX }] }),
        json!({ "method": "ledger_data", "params": [{ "limit": -1 }] }),
        json!({ "method": "ledger_data", "params": [{ "marker": huge_marker }] }),
        json!({ "method": "ledger_data", "params": [{ "marker": { "nested": [1, 2, 3] } }] }),
        json!({ "method": "account_objects", "params": [{ "account": GENESIS_ACCOUNT, "limit": u64::MAX, "marker": huge_marker }] }),
        json!({ "method": "account_lines", "params": [{ "account": GENESIS_ACCOUNT, "limit": 999_999_999u64, "marker": 12345 }] }),
        json!({ "method": "account_tx", "params": [{ "account": GENESIS_ACCOUNT, "limit": u64::MAX, "ledger_index_min": -999, "ledger_index_max": u64::MAX }] }),
        json!({ "method": "book_offers", "params": [{ "taker_gets": {"currency":"XRP"}, "taker_pays": {"currency":"USD","issuer":GENESIS_ACCOUNT}, "limit": u64::MAX }] }),
        json!({ "method": "account_nfts", "params": [{ "account": GENESIS_ACCOUNT, "limit": u64::MAX, "marker": huge_marker }] }),
    ];
    for payload in pagination_bombs {
        let (status, val) = http_post_rpc(rpc_addr, &payload).await;
        assert_eq!(status, 200, "pagination bomb failed: {payload}");
        assert!(
            val["result"]["status"].is_string(),
            "pagination bomb must return structured status: {val}"
        );
    }

    // 2H. Slowloris + abrupt half-closed TCP connections while verifying zero starvation.
    let mut slow_sockets = Vec::new();
    for _ in 0..8 {
        let mut s = TcpStream::connect(rpc_addr).await.unwrap();
        s.write_all(b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            .await
            .unwrap();
        slow_sockets.push(s);
    }
    for _ in 0..8 {
        let mut s = TcpStream::connect(rpc_addr).await.unwrap();
        s.write_all(
            b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4096\r\n\r\n{\"method\":",
        )
        .await
        .unwrap();
        slow_sockets.push(s);
    }
    for _ in 0..8 {
        let mut s = TcpStream::connect(rpc_addr).await.unwrap();
        s.write_all(
            b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 50\r\n\r\n{\"method\":\"pi",
        )
        .await
        .unwrap();
        let _ = s.shutdown().await; // abrupt half-close
    }

    // While all 16 slowloris connections are actively stalled, normal RPC must stay fast & healthy.
    tokio::time::timeout(Duration::from_secs(2), assert_server_healthy(rpc_addr))
        .await
        .expect("server starved under slowloris / half-closed TCP probes!");

    drop(slow_sockets);
    running.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

// ============================================================================
// Probe 3: `simulate` State-Isolation Probes (Concurrent Adversarial Dry-Runs)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_3_simulate_state_isolation_concurrent() {
    let (running, rpc_addr, _peer_addr, dir) = start_public_local_node("probe3_simulate").await;

    // Capture bit-for-bit ledger 1 hashes + genesis account state before adversarial simulations.
    let (_, ledger_before) = http_post_rpc(
        rpc_addr,
        &json!({ "method": "ledger", "params": [{ "ledger_index": 1 }] }),
    )
    .await;
    assert_eq!(ledger_before["result"]["status"], "success");
    let ledger_hash_before = ledger_before["result"]["ledger_hash"]
        .as_str()
        .unwrap()
        .to_owned();
    let account_hash_before = ledger_before["result"]["ledger"]["account_hash"]
        .as_str()
        .unwrap()
        .to_owned();
    let tx_hash_before = ledger_before["result"]["ledger"]["transaction_hash"]
        .as_str()
        .unwrap()
        .to_owned();

    let (_, acct_before) = http_post_rpc(
        rpc_addr,
        &json!({ "method": "account_info", "params": [{ "account": GENESIS_ACCOUNT, "ledger_index": "validated" }] }),
    )
    .await;
    assert_eq!(acct_before["result"]["status"], "success");
    let balance_before = acct_before["result"]["account_data"]["Balance"]
        .as_str()
        .unwrap()
        .to_owned();
    let seq_before = acct_before["result"]["account_data"]["Sequence"]
        .as_u64()
        .unwrap();

    let oversized_hex = "DE".repeat(32 * 1024);
    let sim_payloads: Vec<Value> = vec![
        // Valid unsigned payment (must succeed dry-run with applied=false)
        json!({
            "tx_json": {
                "TransactionType": "Payment",
                "Account": GENESIS_ACCOUNT,
                "Destination": DEST_ACCOUNT,
                "Amount": "100000000"
            }
        }),
        // Valid unsigned binary simulation
        json!({
            "binary": true,
            "tx_json": {
                "TransactionType": "Payment",
                "Account": GENESIS_ACCOUNT,
                "Destination": DEST_ACCOUNT,
                "Amount": "50000000"
            }
        }),
        // Huge fee simulation
        json!({
            "tx_json": {
                "TransactionType": "Payment",
                "Account": GENESIS_ACCOUNT,
                "Destination": DEST_ACCOUNT,
                "Amount": "1000000",
                "Fee": "99999999999999999"
            }
        }),
        // Negative fee
        json!({
            "tx_json": {
                "TransactionType": "Payment",
                "Account": GENESIS_ACCOUNT,
                "Destination": DEST_ACCOUNT,
                "Amount": "1000000",
                "Fee": "-100"
            }
        }),
        // Signed transaction (must be rejected with transactionSigned)
        json!({
            "tx_json": {
                "TransactionType": "Payment",
                "Account": GENESIS_ACCOUNT,
                "Destination": DEST_ACCOUNT,
                "Amount": "1000000",
                "TxnSignature": "30440220AABBCCDD"
            }
        }),
        // Invalid hex tx_blob
        json!({ "tx_blob": "ZZZZZZZZ" }),
        // Odd-length hex tx_blob
        json!({ "tx_blob": "ABC" }),
        // Oversized garbage tx_blob
        json!({ "tx_blob": oversized_hex }),
        // Both tx_json and tx_blob
        json!({ "tx_json": {}, "tx_blob": "1200" }),
        // Missing both
        json!({}),
    ];

    // Fire 30 adversarial `simulate` requests across 3 sequential rounds of 10 concurrent
    // vectors (10 <= MAX_CONCURRENT_SIMULATES=16) so state isolation is exercised under
    // concurrency without deterministically tripping the 16-slot `tooBusy` DoS shedder.
    for round in 0..3usize {
        let mut tasks = Vec::new();
        for (idx, params) in sim_payloads.iter().enumerate() {
            let p = params.clone();
            tasks.push(tokio::spawn(async move {
                let (status, resp) =
                    http_post_rpc(rpc_addr, &json!({ "method": "simulate", "params": [p] })).await;
                assert_eq!(status, 200, "round={round} idx={idx} resp={resp}");
                if idx <= 1 {
                    assert_eq!(
                        resp["result"]["status"], "success",
                        "valid simulate fixture idx={idx} must succeed: {resp}"
                    );
                    assert_eq!(
                        resp["result"]["applied"], false,
                        "simulate MUST always report applied=false: {resp}"
                    );
                } else if resp["result"]["status"] == "success" {
                    assert_eq!(
                        resp["result"]["applied"], false,
                        "simulate MUST always report applied=false: {resp}"
                    );
                } else {
                    assert_eq!(resp["result"]["status"], "error", "resp={resp}");
                    if idx == 4 {
                        assert_eq!(
                            resp["result"]["error"], "transactionSigned",
                            "signed tx must return transactionSigned: {resp}"
                        );
                    }
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
    }

    // Verify ledger 1 hashes are bit-for-bit unchanged.
    let (_, ledger_after) = http_post_rpc(
        rpc_addr,
        &json!({ "method": "ledger", "params": [{ "ledger_index": 1 }] }),
    )
    .await;
    assert_eq!(ledger_after["result"]["ledger_hash"], ledger_hash_before);
    assert_eq!(
        ledger_after["result"]["ledger"]["account_hash"],
        account_hash_before
    );
    assert_eq!(
        ledger_after["result"]["ledger"]["transaction_hash"],
        tx_hash_before
    );

    // Verify genesis account balance & sequence are completely unchanged on BOTH validated & current.
    for tag in ["validated", "current"] {
        let (_, acct_after) = http_post_rpc(
            rpc_addr,
            &json!({ "method": "account_info", "params": [{ "account": GENESIS_ACCOUNT, "ledger_index": tag }] }),
        )
        .await;
        assert_eq!(acct_after["result"]["status"], "success");
        assert_eq!(
            acct_after["result"]["account_data"]["Balance"], balance_before,
            "simulate mutated genesis balance on `{tag}` ledger!"
        );
        assert_eq!(
            acct_after["result"]["account_data"]["Sequence"], seq_before,
            "simulate mutated genesis sequence on `{tag}` ledger!"
        );
    }

    // Verify destination account was NEVER created by simulation.
    let (_, dest_after) = http_post_rpc(
        rpc_addr,
        &json!({ "method": "account_info", "params": [{ "account": DEST_ACCOUNT, "ledger_index": "current" }] }),
    )
    .await;
    assert_eq!(
        dest_after["result"]["error"], "actNotFound",
        "simulate leaked destination account into live ledger: {dest_after}"
    );

    running.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

// ============================================================================
// Probe 4: Input-Validation & Injection Probes (XSS, CRLF, Overflow, Bad IDs)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_4_input_validation_and_injection() {
    let (running, rpc_addr, _peer_addr, dir) = start_public_local_node("probe4_validation").await;

    let long_bad_acct = format!("r{}", "A".repeat(1024));
    let bad_accounts: Vec<Value> = vec![
        json!(""),
        json!("r"),
        json!("not-an-account"),
        json!("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyT0"), // bad checksum
        json!(long_bad_acct),
        json!("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh\r\nX-Injected: pwn"),
        json!("<script>alert(1)</script>"),
        json!(12345),
        json!(null),
        json!({}),
    ];

    for method in [
        "account_info",
        "account_lines",
        "account_objects",
        "account_tx",
        "account_nfts",
        "account_offers",
        "account_channels",
        "account_currencies",
        "gateway_balances",
    ] {
        for bad_acct in &bad_accounts {
            let (status, resp) = http_post_rpc(
                rpc_addr,
                &json!({ "method": method, "params": [{ "account": bad_acct }] }),
            )
            .await;
            assert_eq!(status, 200, "{method}({bad_acct}) status={status}");
            assert_eq!(
                resp["result"]["status"], "error",
                "{method} must reject malformed account {bad_acct}: {resp}"
            );
            assert!(
                resp["result"]["error"].is_string(),
                "{method} missing error string: {resp}"
            );
        }
    }

    // Invalid hashes across `tx`, `ledger`, `ledger_entry`, `transaction_entry`.
    let bad_hashes: Vec<Value> = vec![
        json!(""),
        json!("00"),
        json!("G".repeat(64)),
        json!("A".repeat(63)),
        json!("A".repeat(65)),
        json!("0".repeat(64)),
        json!("A\r\nSet-Cookie: evil=1"),
        json!("<img src=x onerror=alert(1)>"),
        json!(999),
    ];
    for h in &bad_hashes {
        for payload in [
            json!({ "method": "tx", "params": [{ "transaction": h }] }),
            json!({ "method": "ledger", "params": [{ "ledger_hash": h }] }),
            json!({ "method": "ledger_entry", "params": [{ "index": h }] }),
            json!({ "method": "transaction_entry", "params": [{ "tx_hash": h }] }),
        ] {
            let (status, resp) = http_post_rpc(rpc_addr, &payload).await;
            assert_eq!(status, 200);
            assert_eq!(
                resp["result"]["status"], "error",
                "bad hash must return clean error for {payload}: {resp}"
            );
        }
    }

    // Negative / zero / overflow / wrong-type ledger_index values.
    let bad_ledger_indices: Vec<Value> = vec![
        json!(-1),
        json!(-2_147_483_648i64),
        json!(0),
        json!(4_294_967_296u64),
        json!(u64::MAX),
        json!("9999999999999999999999"),
        json!("-1"),
        json!("nonexistent_tag"),
        json!(true),
        json!([]),
        json!({}),
    ];
    for li in &bad_ledger_indices {
        for payload in [
            json!({ "method": "ledger", "params": [{ "ledger_index": li }] }),
            json!({ "method": "account_info", "params": [{ "account": GENESIS_ACCOUNT, "ledger_index": li }] }),
            json!({ "method": "ledger_data", "params": [{ "ledger_index": li }] }),
            json!({ "method": "book_changes", "params": [{ "ledger_index": li }] }),
        ] {
            let (status, resp) = http_post_rpc(rpc_addr, &payload).await;
            assert_eq!(status, 200);
            assert_eq!(
                resp["result"]["status"], "error",
                "bad ledger_index must return clean error for {payload}: {resp}"
            );
        }
    }

    // XSS / CRLF / path-traversal probes on HTTP GET paths — verify no header injection and no 5xx.
    for path in [
        "/<script>alert(1)</script>",
        "/../../etc/passwd",
        "/%0d%0aSet-Cookie:%20evil=1",
        "/api/../../metrics",
    ] {
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        let (status, head, _body) = raw_http_bytes(rpc_addr, req.as_bytes()).await.unwrap();
        assert!(
            status == 400 || status == 403 || status == 404,
            "unexpected status {status} for {path}"
        );
        assert!(
            !head.to_ascii_lowercase().contains("set-cookie:"),
            "CRLF header injection detected in response headers: {head}"
        );
    }

    // CRLF injection in RPC method name and parameters over WebSocket.
    let mut ws = connect_ws(rpc_addr).await;
    for ws_payload in [
        json!({ "id": 1, "command": "ping\r\nX-Injected: 1" }),
        json!({ "id": 2, "command": "<script>alert(1)</script>" }),
        json!({ "id": 3, "command": "account_info", "account": "<script>alert(1)</script>" }),
    ] {
        let resp = ws_rpc_call(
            &mut ws,
            serde_json::to_string(&ws_payload).unwrap().as_bytes(),
        )
        .await;
        assert_eq!(resp["status"], "error", "WS injection probe: {resp}");
    }
    drop(ws);

    assert_server_healthy(rpc_addr).await;
    running.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

// ============================================================================
// Probe 5: P2P Overlay Listener Malformed Framing & Slowloris Resilience
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_5_p2p_overlay_malformed_framing_resilience() {
    let (running, rpc_addr, peer_addr, dir) = start_public_local_node("probe5_p2p").await;

    // 5A. Raw garbage non-TLS bytes to P2P port.
    {
        let mut s = TcpStream::connect(peer_addr).await.unwrap();
        let _ = s
            .write_all(&[
                0xFF, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x16, 0x03, 0x01, 0xFF, 0xFF,
            ])
            .await;
        let _ = s.shutdown().await;
    }

    // 5B. Oversized fake HTTP Upgrade flood (> 64 KiB) to P2P port.
    {
        let mut s = TcpStream::connect(peer_addr).await.unwrap();
        let flood = format!(
            "GET / HTTP/1.1\r\nUpgrade: XRPL/2.2\r\nConnection: Upgrade\r\nX-Pad: {}\r\n\r\n",
            "B".repeat(70 * 1024)
        );
        let _ = s.write_all(flood.as_bytes()).await;
        let _ = s.shutdown().await;
    }

    // 5C. Abrupt connect + immediate drop storm + slowloris P2P sockets.
    let mut held_p2p = Vec::new();
    for _ in 0..8 {
        if let Ok(mut s) = TcpStream::connect(peer_addr).await {
            let _ = s.write_all(b"\x16\x03\x01\x00\x50").await; // truncated TLS ClientHello
            held_p2p.push(s);
        }
    }
    for _ in 0..8 {
        let _ = TcpStream::connect(peer_addr).await;
    }

    // Node must remain 100% healthy and responsive to RPC after malformed P2P barrage.
    tokio::time::timeout(Duration::from_secs(3), assert_server_healthy(rpc_addr))
        .await
        .expect("validator unresponsive after malformed P2P overlay probes!");

    drop(held_p2p);
    running.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bonneville_open_ledger_current_state_rpcs_and_historical_fail_fast() {
    let (running, _rpc_addr, _peer_addr, dir) =
        start_public_local_node("bonneville_current_state").await;
    let handle = running.handle();

    // 1. State-backed RPCs targeting ledger_index: "current" on a Bonneville-backed open ledger
    //    must read live open-ledger state rather than an empty SHAMap.
    let le = handle
        .call_rpc(
            "ledger_entry",
            json!({
                "account_root": GENESIS_ACCOUNT,
                "ledger_index": "current"
            }),
        )
        .await
        .expect("ledger_entry(current) must find genesis account on Bonneville open ledger");
    assert_eq!(le["node"]["Account"], GENESIS_ACCOUNT);
    assert!(le.get("ledger_current_index").is_some());
    assert!(le.get("ledger_hash").is_none());
    assert!(le.get("ledger_index").is_none());
    assert_eq!(le["validated"], false);

    let ao = handle
        .call_rpc(
            "account_objects",
            json!({
                "account": GENESIS_ACCOUNT,
                "ledger_index": "current"
            }),
        )
        .await
        .expect("account_objects(current) must succeed on Bonneville open ledger");
    assert_eq!(ao["status"], "success");
    assert!(ao.get("ledger_current_index").is_some());
    assert!(ao.get("ledger_hash").is_none());
    assert!(ao.get("ledger_index").is_none());
    assert_eq!(ao["validated"], false);

    let al = handle
        .call_rpc(
            "account_lines",
            json!({
                "account": GENESIS_ACCOUNT,
                "ledger_index": "current"
            }),
        )
        .await
        .expect("account_lines(current) must succeed on Bonneville open ledger");
    assert_eq!(al["status"], "success");
    assert!(al.get("ledger_current_index").is_some());
    assert!(al.get("ledger_hash").is_none());
    assert!(al.get("ledger_index").is_none());
    assert_eq!(al["validated"], false);

    let bo = handle
        .call_rpc(
            "book_offers",
            json!({
                "taker_gets": { "currency": "XRP" },
                "taker_pays": { "currency": "USD", "issuer": GENESIS_ACCOUNT },
                "ledger_index": "current"
            }),
        )
        .await
        .expect("book_offers(current) must succeed on Bonneville open ledger");
    assert_eq!(bo["status"], "success");
    assert!(bo.get("ledger_current_index").is_some());
    assert!(bo.get("ledger_hash").is_none());
    assert!(bo.get("ledger_index").is_none());
    assert_eq!(bo["validated"], false);

    let sim = handle
        .call_rpc(
            "simulate",
            json!({
                "ledger_index": "current",
                "tx_json": {
                    "TransactionType": "Payment",
                    "Account": GENESIS_ACCOUNT,
                    "Destination": DEST_ACCOUNT,
                    "Amount": "20000000"
                }
            }),
        )
        .await
        .expect("simulate(current) must succeed on Bonneville open ledger");
    assert_eq!(sim["engine_result"], "tesSUCCESS");

    let pf = handle
        .call_rpc(
            "ripple_path_find",
            json!({
                "ledger_index": "current",
                "source_account": GENESIS_ACCOUNT,
                "destination_account": DEST_ACCOUNT,
                "destination_amount": "1000000"
            }),
        )
        .await
        .expect("ripple_path_find(current) must succeed on Bonneville open ledger");
    assert_eq!(pf["status"], "success");
    assert!(
        !pf["alternatives"].as_array().unwrap().is_empty(),
        "expected XRP path alternative on current open ledger: {pf}"
    );

    let gb = handle
        .call_rpc(
            "gateway_balances",
            json!({
                "account": GENESIS_ACCOUNT,
                "ledger_index": "current"
            }),
        )
        .await
        .expect("gateway_balances(current) must succeed on Bonneville open ledger");
    assert_eq!(gb["status"], "success");

    let lgr_cur = handle
        .call_rpc(
            "ledger",
            json!({
                "ledger_index": "current",
                "accounts": true
            }),
        )
        .await
        .expect("ledger(current, accounts: true) must succeed on Bonneville open ledger");
    assert!(
        !lgr_cur["ledger"]["accountState"]
            .as_array()
            .unwrap()
            .is_empty(),
        "ledger(current, accounts: true) must include live open-ledger state entries"
    );

    let lgr_val = handle
        .call_rpc(
            "ledger",
            json!({
                "ledger_index": "validated",
                "accounts": true
            }),
        )
        .await
        .expect("ledger(validated, accounts: true) must succeed off-loop via bounded snapshot");
    assert!(
        !lgr_val["ledger"]["accountState"]
            .as_array()
            .unwrap()
            .is_empty(),
        "ledger(validated, accounts: true) must include validated state entries"
    );

    // 2. Historical/missing closed ledgers outside Bonneville retention must fail fast with lgrNotFound.
    for (method, params) in [
        (
            "account_info",
            json!({ "account": GENESIS_ACCOUNT, "ledger_index": 999_999 }),
        ),
        (
            "ledger_entry",
            json!({ "account_root": GENESIS_ACCOUNT, "ledger_index": 999_999 }),
        ),
        (
            "account_objects",
            json!({ "account": GENESIS_ACCOUNT, "ledger_index": 999_999 }),
        ),
        (
            "simulate",
            json!({
                "ledger_index": 999_999,
                "tx_json": {
                    "TransactionType": "Payment",
                    "Account": GENESIS_ACCOUNT,
                    "Destination": DEST_ACCOUNT,
                    "Amount": "20000000"
                }
            }),
        ),
    ] {
        let err = handle
            .call_rpc(method, params)
            .await
            .expect_err(&format!("{method} on missing historical seq must fail"));
        assert_eq!(
            err.error, "lgrNotFound",
            "{method} expected lgrNotFound, got {err:?}"
        );
    }

    running.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

// ============================================================================
// Probe 6: /api/telemetry Burst Scraping & Slow-Reader / Stalled TCP Isolation
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_6_telemetry_burst_and_slow_reader_p2p_isolation() {
    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let dir_guard = TempDirGuard(temp_dir("probe6_tel_slow"));
    let dir = &dir_guard.0;
    let ini = format!(
        "[server]\nport_rpc\n[port_rpc]\nip = 127.0.0.1\nport = 5005\nprotocol = http\nadmin = 127.0.0.1\n\
         [node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
        dir.display(),
        dir.display()
    );
    let mut cfg = ValidatorConfig::from_ini_str(&ini, dir).unwrap();
    cfg.rpc_addr.as_mut().unwrap().set_port(0);
    cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
    cfg.standalone = true;
    cfg.start_fresh = true;

    let running = ValidatorNode::start(cfg).await.unwrap();
    let rpc_addr = running.handle().rpc_addr().expect("RPC listener bound");
    let peer_addr = running.handle().peer_addr();

    let probe_res = tokio::spawn(async move {
        // 1. Burst-scrape /api/telemetry concurrently (32 parallel requests) with bounded
        //    deadlines and verify HTTP 200 + valid JSON without stalling the validator.
        let burst_start = std::time::Instant::now();
        let mut burst_tasks = Vec::with_capacity(32);
        for _ in 0..32 {
            burst_tasks.push(tokio::spawn(async move {
                tokio::time::timeout(
                    Duration::from_secs(5),
                    raw_http_bytes(
                        rpc_addr,
                        b"GET /api/telemetry HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                    ),
                )
                .await
                .expect("burst /api/telemetry timed out")
            }));
        }
        for task in burst_tasks {
            let (status, _head, body) = task
                .await
                .expect("telemetry task join")
                .expect("telemetry HTTP response");
            assert_eq!(status, 200, "burst /api/telemetry must return 200");
            let parsed: Value =
                serde_json::from_slice(&body).expect("/api/telemetry must return valid JSON");
            assert!(
                parsed.is_object(),
                "/api/telemetry payload must be a JSON object"
            );
        }
        assert!(
            burst_start.elapsed() < Duration::from_secs(5),
            "32-way /api/telemetry burst stalled: {:?}",
            burst_start.elapsed()
        );

        // 2. Open stalled P2P sockets and slow-reader RPC sockets that pipeline multiple
        //    keep-alive requests without reading any response bytes (inducing real backpressure).
        let mut stalled_peers = Vec::new();
        for _ in 0..8 {
            let mut s = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(peer_addr))
                .await
                .expect("stalled peer connect timed out")
                .expect("connect stalled peer");
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                s.write_all(b"GET / HTTP/1.1\r\nUpgrade: RTXP/2.0\r\nConnection: Upgrade\r\n"),
            )
            .await;
            stalled_peers.push(s);
        }

        let pipelined_telemetry =
            b"GET /api/telemetry HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n"
                .repeat(32);
        let mut stalled_rpc_readers = Vec::new();
        for _ in 0..4 {
            let mut s = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(rpc_addr))
                .await
                .expect("slow RPC reader connect timed out")
                .expect("connect slow RPC reader");
            let _ = tokio::time::timeout(Duration::from_secs(2), s.write_all(&pipelined_telemetry))
                .await;
            stalled_rpc_readers.push(s);
        }

        // While slow readers and stalled P2P sockets remain open, healthy RPC and P2P connections
        // must remain responsive and return valid application-level replies.
        tokio::time::timeout(Duration::from_secs(5), assert_server_healthy(rpc_addr))
            .await
            .expect("healthy RPC timed out under slow-reader load");
        let (status, _head, body) = tokio::time::timeout(
            Duration::from_secs(5),
            raw_http_bytes(
                rpc_addr,
                b"GET /api/telemetry HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            ),
        )
        .await
        .expect("healthy /api/telemetry timed out under slow-reader load")
        .expect("healthy /api/telemetry under slow-reader load");
        assert_eq!(status, 200);
        assert!(serde_json::from_slice::<Value>(&body).is_ok());

        let healthy_tcp =
            tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(peer_addr))
                .await
                .expect("healthy peer connect timed out")
                .expect("healthy peer connect failed");
        let mut tls_builder =
            openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls())
                .expect("TLS connector builder");
        tls_builder.set_verify(openssl::ssl::SslVerifyMode::NONE);
        let ssl = tls_builder
            .build()
            .configure()
            .expect("TLS configure")
            .verify_hostname(false)
            .into_ssl("127.0.0.1")
            .expect("into_ssl");
        let mut healthy_peer =
            tokio_openssl::SslStream::new(ssl, healthy_tcp).expect("SslStream::new");
        tokio::time::timeout(
            Duration::from_secs(2),
            std::pin::Pin::new(&mut healthy_peer).connect(),
        )
        .await
        .expect("healthy peer TLS handshake timed out")
        .expect("healthy peer TLS handshake failed");
        tokio::time::timeout(
            Duration::from_secs(2),
            healthy_peer.write_all(
                b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: XRPL/2.2\r\nConnection: Upgrade\r\n\r\n",
            ),
        )
        .await
        .expect("healthy peer write timed out")
        .expect("healthy peer write");
        tokio::time::timeout(Duration::from_secs(2), healthy_peer.flush())
            .await
            .expect("healthy peer flush timed out")
            .expect("healthy peer flush");
        let mut peer_resp = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(2), healthy_peer.read(&mut peer_resp))
            .await
            .expect("healthy peer response timed out")
            .expect("healthy peer read failed");
        let reply = std::str::from_utf8(&peer_resp[..n]).expect("valid UTF-8 P2P HTTP reply");
        assert!(
            reply.starts_with("HTTP/1.1 "),
            "expected HTTP/1.1 reply from P2P listener over TLS, got: {reply:?}"
        );
        drop(healthy_peer);

        drop(stalled_rpc_readers);
        drop(stalled_peers);
    })
    .await;

    let shutdown_res = running.shutdown().await;
    drop(dir_guard);
    shutdown_res.unwrap();
    if let Err(err) = probe_res {
        if err.is_panic() {
            std::panic::resume_unwind(err.into_panic());
        }
        panic!("probe_6 task failed: {err}");
    }
}
