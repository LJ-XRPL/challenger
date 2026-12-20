//! Strictly opt-in, zero-PII fleet telemetry beacon (`--telemetry` / `--telemetry-url`).
//!
//! Reads the lock-free `CachedTelemetry` snapshot every 60s and POSTs a compact (~400 B)
//! performance-only JSON beacon. Never sends private keys, public keys, IPs, peer lists,
//! account addresses, or RPC queries, and never blocks consensus or RPC.

use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use openssl::ssl::{SslConnector, SslMethod};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;

use crate::handle::ValidatorHandle;

/// Default public Challenger Fleet telemetry ingest endpoint.
pub const DEFAULT_FLEET_TELEMETRY_URL: &str = "https://challenger.lukejudges.com/api/fleet/beacon";
/// Default beacon interval (60 seconds).
pub const DEFAULT_BEACON_INTERVAL: Duration = Duration::from_secs(60);
const BEACON_IO_TIMEOUT: Duration = Duration::from_secs(3);

/// Configuration for the opt-in fleet telemetry beacon.
#[derive(Debug, Clone)]
pub struct FleetBeaconConfig {
    /// Target `http://` or `https://` collector URL.
    pub url: String,
    /// Optional operator-chosen display name (sanitized, max 40 chars).
    pub name: Option<String>,
    /// Interval between beacons.
    pub interval: Duration,
}

impl Default for FleetBeaconConfig {
    fn default() -> Self {
        Self {
            url: DEFAULT_FLEET_TELEMETRY_URL.to_owned(),
            name: None,
            interval: DEFAULT_BEACON_INTERVAL,
        }
    }
}

/// Sanitizes an optional operator label to printable ASCII `[a-zA-Z0-9._- ]` (max 40 chars).
#[must_use]
pub fn sanitize_name(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' '))
        .take(40)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Generates an ephemeral 16-hex-char per-boot session ID (not tied to any node key).
#[must_use]
pub fn generate_session_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = u128::from(std::process::id());
    let mixed = nanos ^ (pid.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    format!("{:016x}", (mixed as u64) ^ ((mixed >> 64) as u64))
}

/// Extracts a strictly whitelisted, zero-PII performance beacon from `CachedTelemetry.json_bytes`.
#[must_use]
pub fn build_beacon_payload(
    session_id: &str,
    name: Option<&str>,
    telemetry_json: &[u8],
) -> Option<Vec<u8>> {
    let snap: Value = serde_json::from_slice(telemetry_json).ok()?;
    let node = snap.get("node")?;
    let ledger = snap.get("ledger");
    let overlay = snap.get("overlay");
    let nodestore = snap.get("nodestore");
    let runtime = snap.get("runtime");

    let rss_bytes = runtime
        .and_then(|r| r.get("rss_bytes"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let disk_bytes = nodestore
        .and_then(|ns| ns.get("log_bytes"))
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .saturating_add(
            nodestore
                .and_then(|ns| ns.get("idx_bytes"))
                .and_then(Value::as_u64)
                .unwrap_or(0),
        );
    let top_stall_handler = runtime
        .and_then(|r| r.get("event_loop_stalls"))
        .and_then(Value::as_object)
        .and_then(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_u64().map(|n| (k.as_str(), n)))
                .max_by_key(|&(_, n)| n)
                .map(|(k, n)| format!("{k}:{n}"))
        })
        .unwrap_or_else(|| "none".to_owned());
    #[allow(unused_mut)]
    let mut feat_list: Vec<&str> = Vec::new();
    #[cfg(feature = "decider")]
    feat_list.push("decider");
    let features = if feat_list.is_empty() {
        "default".to_owned()
    } else {
        feat_list.join(",")
    };
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(0);

    let server_state = node
        .get("server_state")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let validating = server_state == "validating"
        || node
            .get("proposing")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || node
            .get("validating")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let uptime_s = node
        .get("uptime_s")
        .or_else(|| node.get("uptime_seconds"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let validated_seq = ledger
        .and_then(|l| l.get("validated"))
        .and_then(|v| v.get("ledger_seq").or_else(|| v.get("seq")))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let payload = json!({
        "schema": 1,
        "session_id": session_id,
        "name": name.and_then(sanitize_name),
        "version": env!("CARGO_PKG_VERSION"),
        "git_sha": option_env!("CHALLENGER_GIT_SHA").unwrap_or("unknown"),
        "features": features,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "cpu_cores": cpu_cores,
        "network_id": node.get("network_id").and_then(Value::as_u64).unwrap_or(0),
        "server_state": server_state,
        "validating": validating,
        "uptime_s": uptime_s,
        "peers": overlay.and_then(|o| o.get("peer_count")).and_then(Value::as_u64).unwrap_or(0),
        "validated_seq": validated_seq,
        "validated_tip_lag": runtime
            .and_then(|r| r.get("validated_tip_lag_ledgers"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
        "durable_lag": runtime
            .and_then(|r| r.get("validated_durable_lag_ledgers"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
        "complete_ledgers_gaps": runtime
            .and_then(|r| r.get("complete_ledgers_gaps"))
            .and_then(Value::as_u64)
            .unwrap_or(0),
        "rss_mb": (rss_bytes as f64 / (1024.0 * 1024.0) * 10.0).round() / 10.0,
        "disk_mb": (disk_bytes as f64 / (1024.0 * 1024.0) * 10.0).round() / 10.0,
        "close_ms": runtime.and_then(|r| r.get("last_close_ledger_ms")).and_then(Value::as_u64).unwrap_or(0),
        "apply_ms": nodestore.and_then(|ns| ns.get("bonneville_last_apply_ms")).and_then(Value::as_u64).unwrap_or(0),
        "persist_ms": runtime.and_then(|r| r.get("last_store_persist_ms")).and_then(Value::as_u64).unwrap_or(0),
        "acquire_ms": runtime.and_then(|r| r.get("last_ledger_acquire_ms")).and_then(Value::as_u64).unwrap_or(0),
        "max_stall_ms": runtime.and_then(|r| r.get("event_loop_max_stall_ms")).and_then(Value::as_u64).unwrap_or(0),
        "top_stall_handler": top_stall_handler,
        "wrong_ledger_total": runtime.and_then(|r| r.get("wrong_ledger_switches_total")).and_then(Value::as_u64).unwrap_or(0),
        "overlay_dropped": runtime.and_then(|r| r.get("overlay_bulk_dropped_total")).and_then(Value::as_u64).unwrap_or(0),
        "rpc_requests_total": runtime.and_then(|r| r.get("rpc_requests_total")).and_then(Value::as_u64).unwrap_or(0),
        "rpc_overload_total": runtime.and_then(|r| r.get("rpc_requests_rejected_overload_total")).and_then(Value::as_u64).unwrap_or(0),
        "rpc_q_wait_us": runtime.and_then(|r| r.get("rpc_queue_wait_us_max")).and_then(Value::as_u64).unwrap_or(0),
    });

    serde_json::to_vec(&payload).ok()
}

fn parse_http_url(url: &str) -> Result<(bool, String, u16, String), String> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("unsupported telemetry URL scheme: {url}"));
    };
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) if !h.contains(']') => {
            let port: u16 = p
                .parse()
                .map_err(|_| format!("invalid port in telemetry URL: {url}"))?;
            (h.to_owned(), port)
        }
        _ => (host_port.to_owned(), if https { 443 } else { 80 }),
    };
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || path
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(format!("invalid host or path in telemetry URL: {url}"));
    }
    Ok((https, host, port, path))
}

/// Sends a single fire-and-forget JSON beacon with a strict 3s timeout.
pub async fn send_beacon(url: &str, body: &[u8]) -> Result<u16, String> {
    let (https, host, port, path) = parse_http_url(url)?;
    let req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: challenger-beacon/{}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION"),
        body.len()
    );

    tokio::time::timeout(BEACON_IO_TIMEOUT, async {
        let tcp = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|e| format!("connect failed: {e}"))?;
        let mut resp_buf = [0u8; 256];
        let n = if https {
            let mut builder =
                SslConnector::builder(SslMethod::tls()).map_err(|e| format!("ssl builder: {e}"))?;
            for ca_path in [
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/cert.pem",
            ] {
                if std::path::Path::new(ca_path).exists() {
                    let _ = builder.set_ca_file(ca_path);
                    break;
                }
            }
            let connector = builder.build();
            let ssl = connector
                .configure()
                .map_err(|e| format!("ssl configure: {e}"))?
                .into_ssl(&host)
                .map_err(|e| format!("ssl into_ssl: {e}"))?;
            let mut tls = SslStream::new(ssl, tcp).map_err(|e| format!("ssl stream: {e}"))?;
            Pin::new(&mut tls)
                .connect()
                .await
                .map_err(|e| format!("tls connect: {e}"))?;
            tls.write_all(req.as_bytes())
                .await
                .map_err(|e| format!("tls write: {e}"))?;
            tls.write_all(body)
                .await
                .map_err(|e| format!("tls write body: {e}"))?;
            tls.flush().await.map_err(|e| format!("tls flush: {e}"))?;
            tls.read(&mut resp_buf).await.unwrap_or(0)
        } else {
            let mut tcp = tcp;
            tcp.write_all(req.as_bytes())
                .await
                .map_err(|e| format!("tcp write: {e}"))?;
            tcp.write_all(body)
                .await
                .map_err(|e| format!("tcp write body: {e}"))?;
            tcp.flush().await.map_err(|e| format!("tcp flush: {e}"))?;
            tcp.read(&mut resp_buf).await.unwrap_or(0)
        };
        let head = std::str::from_utf8(&resp_buf[..n]).unwrap_or("");
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        Ok(status)
    })
    .await
    .map_err(|_| "beacon timeout".to_owned())?
}

/// Spawns the opt-in background telemetry beacon task (exits automatically on node shutdown).
pub fn spawn_fleet_beacon(
    handle: ValidatorHandle,
    cfg: FleetBeaconConfig,
) -> tokio::task::JoinHandle<()> {
    let session_id = generate_session_id();
    let mut rx = handle.subscribe_telemetry();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(cfg.interval);
        // Wait a few seconds after startup for the first telemetry snapshot.
        tokio::time::sleep(Duration::from_secs(5)).await;
        loop {
            let snap_bytes = rx.borrow().as_ref().map(|c| c.json_bytes.clone());
            if let Some(bytes) = snap_bytes {
                if let Some(body) = build_beacon_payload(&session_id, cfg.name.as_deref(), &bytes) {
                    if let Err(e) = send_beacon(&cfg.url, &body).await {
                        tracing::debug!(error = %e, url = %cfg.url, "fleet telemetry beacon skipped");
                    }
                }
            }
            tokio::select! {
                _ = ticker.tick() => {}
                res = rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                    // Continue waiting for the periodic tick; we only detect channel close here.
                    ticker.tick().await;
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn beacon_payload_is_zero_pii_and_whitelisted() {
        let fake_snap = json!({
            "node": {
                "network_id": 0,
                "server_state": "validating",
                "validating": true,
                "uptime_seconds": 3600,
                "pubkey_node": "n9SECRET_SHOULD_NOT_APPEAR",
                "rpc_addr": "10.0.0.5:5005"
            },
            "ledger": { "validated": { "seq": 108729000 } },
            "overlay": { "peer_count": 24, "peers": [{"ip": "1.2.3.4"}] },
            "runtime": {
                "rss_bytes": 26_214_400,
                "last_close_ledger_ms": 48,
                "last_store_persist_ms": 11,
                "last_ledger_acquire_ms": 95,
                "event_loop_max_stall_ms": 14,
                "validated_tip_lag_ledgers": 0,
                "wrong_ledger_switches_total": 0,
                "rpc_requests_total": 12345,
                "rpc_requests_rejected_overload_total": 0
            }
        });
        let raw = serde_json::to_vec(&fake_snap).unwrap();
        let body = build_beacon_payload("0123456789abcdef", Some("hermes-node!@#"), &raw).unwrap();
        let text = String::from_utf8(body.clone()).unwrap();
        assert!(!text.contains("SECRET_SHOULD_NOT_APPEAR"));
        assert!(!text.contains("10.0.0.5"));
        assert!(!text.contains("1.2.3.4"));

        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["name"], "hermes-node");
        assert_eq!(parsed["validated_seq"], 108729000);
        assert_eq!(parsed["rss_mb"], 25.0);
        assert_eq!(parsed["close_ms"], 48);
    }

    #[tokio::test]
    async fn send_beacon_posts_to_local_collector() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}")
                .await
                .unwrap();
            req
        });

        let status = send_beacon(
            &format!("http://{addr}/api/fleet/beacon"),
            br#"{"schema":1,"session_id":"abcd"}"#,
        )
        .await
        .unwrap();
        assert_eq!(status, 200);
        let received = srv.await.unwrap();
        assert!(received.starts_with("POST /api/fleet/beacon HTTP/1.1"));
        assert!(received.contains("\"session_id\":\"abcd\""));
    }
}
