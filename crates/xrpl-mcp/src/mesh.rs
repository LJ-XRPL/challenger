//! Challenger Mesh telemetry, relay health, join guide, and key-free submit pre-flight tools.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use openssl::ssl::{SslConnector, SslMethod};
use serde_json::{json, Value};
use tokio::sync::Semaphore;
use xrpl_codec::field::sf;
use xrpl_codec::sign::{verify_multisigner, verify_transaction_signature};
use xrpl_codec::{deserialize, STAmount, TransactionType};
use xrpl_crypto::{sha512_half_prefixed, HashPrefix, PublicKey};

use crate::rpc_client::{RpcClient, RpcClientError};

/// Default Challenger network manifest URL.
pub const DEFAULT_MANIFEST_URL: &str = "https://challenger.lukejudges.com/network.json";

/// Default Mini-Jev edge router stats URL.
pub const DEFAULT_ROUTER_STATS_URL: &str = "https://mesh.lukejudges.com/router/stats";

/// Default Challenger live validator performance JSON URL.
pub const DEFAULT_LIVE_PERF_URL: &str = "https://challenger.lukejudges.com/live.json";

/// Public global Anycast / Mini-Jev Mesh WebSocket endpoint (WebSocket-only).
pub const MESH_WS_ENDPOINT: &str = "wss://mesh.lukejudges.com/";

/// Default Challenger Lakehouse archive manifest URL (Cloudflare R2 public custom domain).
pub const DEFAULT_LAKEHOUSE_MANIFEST_URL: &str = "https://archive.lukejudges.com/manifest.json";

/// Fallback Challenger Lakehouse manifest URL via the Cloudflare Worker edge router.
pub const FALLBACK_LAKEHOUSE_MANIFEST_URL: &str = "https://mesh.lukejudges.com/archive/manifest";

/// Default Challenger Lakehouse edge ledger base URL (`{base}/{seq}`).
pub const DEFAULT_LAKEHOUSE_EDGE_URL: &str = "https://mesh.lukejudges.com/archive/ledger";

/// Default timeout for mesh HTTPS probes.
pub const MESH_HTTP_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum response body accepted from mesh HTTPS endpoints (512 KiB).
const MAX_MESH_RESPONSE_BYTES: usize = 512 * 1024;

/// Maximum response body accepted from Lakehouse historical ledger reads (4 MiB).
const MAX_LAKEHOUSE_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum accepted raw `tx_blob` size in bytes (matches relay limit: 7 KiB).
pub const MAX_TX_BLOB_BYTES: usize = 7 * 1024;

/// Default minimum transaction fee in drops when no higher open/base fee is known.
const DEFAULT_MIN_FEE_DROPS: u64 = 10;

/// Maximum forward sequence gap allowed ahead of validated `AccountRoot.Sequence`.
const MAX_PRE_SEQ_GAP: u32 = 8;

/// Core Challenger Mesh relays (`key`, `id`, `region`, `base_url`).
pub const CORE_RELAYS: &[(&str, &str, &str, &str)] = &[
    (
        "eu",
        "eu-relayer",
        "eu-central",
        "https://light.lukejudges.com",
    ),
    (
        "us-east",
        "us-east-relayer",
        "us-east",
        "https://us-east.light.lukejudges.com",
    ),
    (
        "us-west",
        "us-west-relayer",
        "us-west",
        "https://us-west.light.lukejudges.com",
    ),
    (
        "apac",
        "apac-relayer",
        "ap-southeast",
        "https://apac.light.lukejudges.com",
    ),
    (
        "gcc",
        "gcc-relayer",
        "me-central",
        "https://gcc.lukejudges.com",
    ),
];

/// Parsed and SSRF-validated `https://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpsUrl {
    /// Lowercased hostname (without brackets for IPv6).
    pub host: String,
    /// Target TCP port (defaults to 443).
    pub port: u16,
    /// Request path and optional query string, always starting with `/`.
    pub path_and_query: String,
}

/// Returns `true` if `ip` is loopback, private, link-local, CGNAT, multicast, or otherwise
/// disallowed for outbound SSRF-protected HTTPS requests.
#[must_use]
pub fn is_disallowed_ssrf_ip(ip: IpAddr) -> bool {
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
        || o[0] == 0 // 0.0.0.0/8
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT / Tailscale
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // 192.0.2.0/24 TEST-NET-1
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // 198.51.100.0/24 TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // 203.0.113.0/24 TEST-NET-3
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

/// Maximum concurrent outbound HTTPS requests allowed across all MCP callers.
const MAX_CONCURRENT_HTTPS_FETCHES: usize = 16;

static HTTPS_FETCH_SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn https_fetch_semaphore() -> &'static Arc<Semaphore> {
    HTTPS_FETCH_SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_HTTPS_FETCHES)))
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
        || seg[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] // 64:ff9b::/96 NAT64 well-known
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001) // 64:ff9b:1::/48 NAT64 local-use
        || seg[..6] == [0, 0, 0, 0, 0, 0] // ::/96 IPv4-compatible
}

/// Validates that `url` is a public `https://` URL and does not target localhost,
/// private networks, or link-local metadata endpoints (SSRF protection).
pub fn parse_and_validate_https_url(url: &str) -> Result<ParsedHttpsUrl, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err("URL must be non-empty and at most 256 bytes".to_owned());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("URL must not contain whitespace or control characters".to_owned());
    }
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| "URL must use https:// scheme (http:// is rejected)".to_owned())?;

    let (authority, path_and_query) = match rest.find(['/', '?', '#']) {
        Some(idx) => {
            let (auth, tail) = rest.split_at(idx);
            let clean_tail = tail.split('#').next().unwrap_or("");
            let path = if clean_tail.is_empty() || clean_tail.starts_with('?') {
                format!("/{clean_tail}")
            } else {
                clean_tail.to_owned()
            };
            (auth, path)
        }
        None => (rest, "/".to_owned()),
    };

    if authority.is_empty() {
        return Err("URL is missing a host".to_owned());
    }
    if authority.contains('@') {
        return Err("URL must not contain userinfo".to_owned());
    }

    let (host_raw, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed
            .find(']')
            .ok_or_else(|| "unclosed IPv6 bracket in URL host".to_owned())?;
        let ipv6_str = &bracketed[..close];
        let after = &bracketed[close + 1..];
        let port = if after.is_empty() {
            443u16
        } else if let Some(port_str) = after.strip_prefix(':') {
            let p: u16 = port_str
                .parse()
                .map_err(|_| "invalid port in URL".to_owned())?;
            if p == 0 {
                return Err("port 0 is not allowed".to_owned());
            }
            p
        } else {
            return Err("invalid authority syntax after IPv6 literal".to_owned());
        };
        (ipv6_str, port)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        let p: u16 = port_str
            .parse()
            .map_err(|_| "invalid port in URL".to_owned())?;
        if p == 0 {
            return Err("port 0 is not allowed".to_owned());
        }
        (h, p)
    } else {
        (authority, 443u16)
    };

    if host_raw.is_empty() {
        return Err("URL host must not be empty".to_owned());
    }

    let host_lower = host_raw.to_ascii_lowercase();
    let host_trimmed = host_lower.trim_end_matches('.');

    if host_trimmed.is_empty()
        || host_trimmed == "localhost"
        || host_trimmed == "ip6-localhost"
        || host_trimmed.ends_with(".localhost")
        || host_trimmed.ends_with(".local")
        || host_trimmed.ends_with(".internal")
        || host_trimmed.ends_with(".localdomain")
        || host_trimmed == "metadata.google.internal"
    {
        return Err(format!(
            "SSRF blocked: host `{host_trimmed}` is local or internal"
        ));
    }

    if let Ok(ip) = host_trimmed.parse::<IpAddr>() {
        if is_disallowed_ssrf_ip(ip) {
            return Err(format!(
                "SSRF blocked: IP `{ip}` is private, loopback, or link-local"
            ));
        }
    } else {
        if !host_trimmed.contains('.') {
            return Err(format!(
                "SSRF blocked: host `{host_trimmed}` must be a fully qualified domain name or public IP"
            ));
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
                return Err(format!("invalid hostname `{host_trimmed}`"));
            }
        }
    }

    Ok(ParsedHttpsUrl {
        host: host_trimmed.to_owned(),
        port,
        path_and_query,
    })
}

/// Performs an SSRF-validated HTTPS GET request and parses the JSON response body.
pub async fn fetch_https_json(url: &str, timeout: Duration) -> Result<Value, String> {
    fetch_https_json_with_limit(url, timeout, MAX_MESH_RESPONSE_BYTES).await
}

/// Performs an SSRF-validated HTTPS GET request with a custom response-size cap.
pub async fn fetch_https_json_with_limit(
    url: &str,
    timeout: Duration,
    max_bytes: usize,
) -> Result<Value, String> {
    if max_bytes == 0 {
        return Err("max_bytes must be > 0".to_owned());
    }
    let parsed = parse_and_validate_https_url(url)?;
    let url_owned = url.to_owned();
    let deadline = Instant::now() + timeout;

    // Resolve DNS asynchronously with a timeout BEFORE acquiring a concurrency
    // semaphore permit or spawning a blocking task so blackholed DNS cannot
    // tie up all permits past the request timeout.
    let dns_timeout = deadline.saturating_duration_since(Instant::now());
    if dns_timeout.is_zero() {
        return Err(format!(
            "HTTPS request to {url_owned} timed out after {}s",
            timeout.as_secs()
        ));
    }
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        dns_timeout,
        tokio::net::lookup_host((parsed.host.as_str(), parsed.port)),
    )
    .await
    .map_err(|_| {
        format!(
            "DNS resolution for `{}` timed out after {}s",
            parsed.host,
            timeout.as_secs()
        )
    })?
    .map_err(|e| format!("DNS resolution failed for `{}`: {e}", parsed.host))?
    .filter(|sa| !is_disallowed_ssrf_ip(sa.ip()))
    .collect();
    let target_addr = *addrs.first().ok_or_else(|| {
        format!(
            "SSRF blocked: `{}` resolved only to private/loopback/link-local addresses",
            parsed.host
        )
    })?;

    let permit_timeout = deadline.saturating_duration_since(Instant::now());
    if permit_timeout.is_zero() {
        return Err(format!(
            "HTTPS request to {url_owned} timed out after {}s",
            timeout.as_secs()
        ));
    }
    let permit = tokio::time::timeout(
        permit_timeout,
        Arc::clone(https_fetch_semaphore()).acquire_owned(),
    )
    .await
    .map_err(|_| {
        format!(
            "HTTPS request to {url_owned} timed out waiting for concurrency permit after {}s",
            timeout.as_secs()
        )
    })?
    .map_err(|_| "HTTPS concurrency semaphore closed".to_owned())?;

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(format!(
            "HTTPS request to {url_owned} timed out after {}s",
            timeout.as_secs()
        ));
    }

    tokio::time::timeout(
        remaining,
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            fetch_https_json_blocking(&parsed, target_addr, remaining, max_bytes)
        }),
    )
    .await
    .map_err(|_| {
        format!(
            "HTTPS request to {url_owned} timed out after {}s",
            timeout.as_secs()
        )
    })?
    .map_err(|e| format!("HTTPS worker task failed: {e}"))?
}

fn fetch_https_json_blocking(
    parsed: &ParsedHttpsUrl,
    target_addr: SocketAddr,
    timeout: Duration,
    max_bytes: usize,
) -> Result<Value, String> {
    let deadline = Instant::now() + timeout;

    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(format!("HTTPS request to `{}` timed out", parsed.host));
    }
    let tcp = TcpStream::connect_timeout(&target_addr, rem)
        .map_err(|e| format!("TCP connect failed: {e}"))?;
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(format!("HTTPS request to `{}` timed out", parsed.host));
    }
    tcp.set_read_timeout(Some(rem))
        .map_err(|e| format!("set_read_timeout failed: {e}"))?;
    tcp.set_write_timeout(Some(rem))
        .map_err(|e| format!("set_write_timeout failed: {e}"))?;

    let mut builder = SslConnector::builder(SslMethod::tls())
        .map_err(|e| format!("TLS connector init failed: {e}"))?;
    let ca_candidates = [
        std::env::var("SSL_CERT_FILE").ok(),
        Some("/etc/ssl/certs/ca-certificates.crt".to_owned()),
        Some("/etc/ssl/cert.pem".to_owned()),
        Some("/etc/pki/tls/certs/ca-bundle.crt".to_owned()),
        Some("/etc/ssl/ca-bundle.pem".to_owned()),
    ];
    for path in ca_candidates.into_iter().flatten() {
        if std::path::Path::new(&path).is_file() && builder.set_ca_file(&path).is_ok() {
            break;
        }
    }
    let connector = builder.build();
    let mut tls = connector
        .connect(&parsed.host, tcp)
        .map_err(|e| format!("TLS handshake failed: {e}"))?;

    read_and_parse_https_json(
        &mut tls,
        &parsed.host,
        parsed.port,
        &parsed.path_and_query,
        deadline,
        timeout,
        max_bytes,
        |s, d| {
            let _ = s.get_ref().set_read_timeout(Some(d));
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn read_and_parse_https_json<S: Read + Write>(
    stream: &mut S,
    host: &str,
    port: u16,
    path_and_query: &str,
    deadline: Instant,
    timeout: Duration,
    max_bytes: usize,
    mut set_read_timeout: impl FnMut(&S, Duration),
) -> Result<Value, String> {
    let host_header = if host.contains(':') {
        if port == 443 {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        }
    } else if port == 443 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };

    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: challenger-mcp/0.1\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("HTTP write failed: {e}"))?;
    let _ = stream.flush();

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(format!(
                "HTTPS response read from `{host}` exceeded {}ms deadline",
                timeout.as_millis()
            ));
        }
        set_read_timeout(stream, deadline.saturating_duration_since(now));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if n > max_bytes.saturating_sub(buf.len()) {
                    return Err(format!(
                        "HTTPS response from `{host}` exceeded max size limit of {max_bytes} bytes"
                    ));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(format!(
                    "HTTPS response read from `{host}` timed out after {}ms",
                    timeout.as_millis()
                ));
            }
            Err(e) => return Err(format!("HTTP read failed: {e}")),
        }
    }

    let header_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response (missing header terminator)".to_owned())?;
    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| "non-UTF8 HTTP response headers".to_owned())?;
    let status_line = head.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code != 200 {
        return Err(format!("unexpected HTTP status {status_code}"));
    }

    let body_slice = &buf[header_end + 4..];
    let is_chunked = head.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let decoded;
    let json_bytes = if is_chunked {
        decoded = decode_chunked(body_slice, max_bytes)?;
        decoded.as_slice()
    } else {
        body_slice
    };

    serde_json::from_slice(json_bytes).map_err(|e| format!("invalid JSON response: {e}"))
}

fn decode_chunked(mut data: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let len_str = std::str::from_utf8(&data[..pos])
            .map_err(|_| "invalid chunk size encoding".to_owned())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len =
            usize::from_str_radix(len_str, 16).map_err(|_| "invalid hex chunk size".to_owned())?;
        data = &data[pos + 2..];
        if chunk_len == 0 {
            break;
        }
        if data.len() < chunk_len {
            return Err("truncated chunked HTTP body".to_owned());
        }
        if chunk_len > max_bytes.saturating_sub(out.len()) {
            return Err("decoded chunked body exceeded max size limit".to_owned());
        }
        out.extend_from_slice(&data[..chunk_len]);
        data = &data[chunk_len..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    Ok(out)
}

/// Implements `xrpl_mesh_status`: fetches the Challenger Mesh manifest and Mini-Jev router
/// stats in parallel (non-fatal if one fails) and returns a structured fleet summary.
pub async fn tool_mesh_status(args: &Value) -> Result<Value, String> {
    let manifest_url = args
        .get("manifest_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_MANIFEST_URL);
    let router_stats_url = args
        .get("router_stats_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_ROUTER_STATS_URL);

    // Validate both URLs upfront so SSRF attempts are rejected immediately.
    parse_and_validate_https_url(manifest_url)?;
    parse_and_validate_https_url(router_stats_url)?;

    let (manifest_res, router_res) = tokio::join!(
        fetch_https_json(manifest_url, MESH_HTTP_TIMEOUT),
        fetch_https_json(router_stats_url, MESH_HTTP_TIMEOUT),
    );

    if let (Err(m_err), Err(r_err)) = (&manifest_res, &router_res) {
        return Err(format!(
            "both mesh endpoints failed: manifest ({m_err}); router_stats ({r_err})"
        ));
    }

    let mut relays_healthy: u64 = 0;
    let mut relays_total: u64 = 0;
    let mut total_clients: u64 = 0;
    let mut total_proofs_served: u64 = 0;
    let mut total_proof_cache_hits: u64 = 0;
    let mut total_proof_hedged: u64 = 0;
    let mut total_proof_peer_timeouts: u64 = 0;
    let mut total_submit_preflight_rejected: u64 = 0;
    let mut total_submit_hub_forwarded: u64 = 0;
    let mut relays = Vec::new();
    let mut manifest_error: Option<String> = None;

    match manifest_res {
        Ok(manifest) => {
            if let Some(nodes) = manifest.get("nodes").and_then(Value::as_array) {
                for n in nodes {
                    relays_total += 1;
                    let healthy = n.get("healthy").and_then(Value::as_bool).unwrap_or(false);
                    if healthy {
                        relays_healthy += 1;
                    }
                    let clients = n.get("clients").and_then(Value::as_u64).unwrap_or(0);
                    let proofs_served = n.get("proofs_served").and_then(Value::as_u64).unwrap_or(0);
                    let proof_cache_hits = n
                        .get("proof_cache_hits")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let proof_coalesced = n
                        .get("proof_coalesced")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let proof_hedged = n.get("proof_hedged").and_then(Value::as_u64).unwrap_or(0);
                    let proof_peer_timeouts = n
                        .get("proof_peer_timeouts")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let submit_preflight_rejected = n
                        .get("submit_preflight_rejected")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let submit_hub_forwarded = n
                        .get("submit_hub_forwarded")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);

                    total_clients = total_clients.saturating_add(clients);
                    total_proofs_served = total_proofs_served.saturating_add(proofs_served);
                    total_proof_cache_hits =
                        total_proof_cache_hits.saturating_add(proof_cache_hits);
                    total_proof_hedged = total_proof_hedged.saturating_add(proof_hedged);
                    total_proof_peer_timeouts =
                        total_proof_peer_timeouts.saturating_add(proof_peer_timeouts);
                    total_submit_preflight_rejected =
                        total_submit_preflight_rejected.saturating_add(submit_preflight_rejected);
                    total_submit_hub_forwarded =
                        total_submit_hub_forwarded.saturating_add(submit_hub_forwarded);

                    relays.push(json!({
                        "id": n.get("id"),
                        "url": n.get("url"),
                        "region": n.get("region"),
                        "kind": n.get("kind"),
                        "healthy": healthy,
                        "peers": n.get("peers"),
                        "clients": clients,
                        "latest_ledger_seq": n.get("latest_ledger_seq"),
                        "proofs_served": proofs_served,
                        "proof_cache_hits": proof_cache_hits,
                        "proof_coalesced": proof_coalesced,
                        "proof_hedged": proof_hedged,
                        "proof_peer_timeouts": proof_peer_timeouts,
                        "submit_preflight_rejected": submit_preflight_rejected,
                        "submit_hub_forwarded": submit_hub_forwarded,
                        "rpc_telemetry": n.get("rpc_telemetry"),
                    }));
                }
            }
        }
        Err(e) => {
            manifest_error = Some(e);
        }
    }

    let cache_hit_pct = if total_proofs_served > 0 {
        ((total_proof_cache_hits as f64 / total_proofs_served as f64) * 10_000.0).round() / 100.0
    } else {
        0.0
    };

    let mut router_stats_error: Option<String> = None;
    let router_bandit = match router_res {
        Ok(stats) => json!({
            "router": stats.get("router"),
            "manifest_age_ms": stats.get("manifest_age_ms"),
            "weights": stats.get("weights"),
            "caller_region": stats.get("caller_region"),
            "candidates": stats.get("candidates"),
        }),
        Err(e) => {
            router_stats_error = Some(e);
            Value::Null
        }
    };

    Ok(json!({
        "mesh_endpoint": MESH_WS_ENDPOINT,
        "manifest_url": manifest_url,
        "router_stats_url": router_stats_url,
        "fleet_summary": {
            "relays_healthy": relays_healthy,
            "relays_total": relays_total,
            "total_clients": total_clients,
            "total_proofs_served": total_proofs_served,
            "cache_hit_pct": cache_hit_pct,
            "total_proof_hedged": total_proof_hedged,
            "total_proof_peer_timeouts": total_proof_peer_timeouts,
            "total_submit_preflight_rejected": total_submit_preflight_rejected,
            "total_submit_hub_forwarded": total_submit_hub_forwarded,
        },
        "relays": relays,
        "router_bandit": router_bandit,
        "manifest_error": manifest_error,
        "router_stats_error": router_stats_error,
    }))
}

fn build_relay_health_url(base_or_url: &str) -> Result<String, String> {
    let parsed = parse_and_validate_https_url(base_or_url)?;
    let trimmed = base_or_url.trim().trim_end_matches('/');
    if parsed.path_and_query == "/" || parsed.path_and_query.is_empty() {
        Ok(format!("{trimmed}/health"))
    } else if parsed.path_and_query.ends_with("/health") {
        Ok(trimmed.to_owned())
    } else {
        Ok(format!("{trimmed}/health"))
    }
}

fn summarize_relay_health(
    id: &str,
    region: Option<&str>,
    url: &str,
    res: Result<Value, String>,
) -> Value {
    match res {
        Ok(h) => json!({
            "relay": id,
            "region": region,
            "url": url,
            "ok": true,
            "status": h.get("status"),
            "peers": h.get("peers"),
            "clients": h.get("clients"),
            "max_clients": h.get("max_clients"),
            "latest_ledger_seq": h.get("latest_ledger_seq"),
            "proofs_served": h.get("proofs_served"),
            "proof_cache_hits": h.get("proof_cache_hits"),
            "proof_hedged": h.get("proof_hedged").unwrap_or(&json!(0)),
            "submit_preflight_rejected": h.get("submit_preflight_rejected").unwrap_or(&json!(0)),
            "rpc_telemetry": h.get("rpc_telemetry"),
            "raw": h,
        }),
        Err(err) => json!({
            "relay": id,
            "region": region,
            "url": url,
            "ok": false,
            "error": err,
        }),
    }
}

/// Implements `xrpl_mesh_relay_health`: fetches `/health` from one of the 5 core relays,
/// all 5 in parallel (`"all"`), or an SSRF-validated custom `https://` relay URL.
pub async fn tool_mesh_relay_health(args: &Value) -> Result<Value, String> {
    let relay = args
        .get("relay")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "missing required parameter `relay` (\"eu\", \"us-east\", \"us-west\", \"apac\", \"gcc\", \"all\", or https:// URL)".to_owned()
        })?;

    if relay.eq_ignore_ascii_case("all") {
        let mut set = tokio::task::JoinSet::new();
        for (idx, &(key, id, region, base_url)) in CORE_RELAYS.iter().enumerate() {
            let health_url = format!("{base_url}/health");
            set.spawn(async move {
                let res = fetch_https_json(&health_url, MESH_HTTP_TIMEOUT).await;
                (idx, key, id, region, health_url, res)
            });
        }
        let mut collected = Vec::with_capacity(CORE_RELAYS.len());
        while let Some(joined) = set.join_next().await {
            if let Ok(item) = joined {
                collected.push(item);
            }
        }
        collected.sort_by_key(|(idx, _, _, _, _, _)| *idx);
        let relays: Vec<Value> = collected
            .into_iter()
            .map(|(_, _key, id, region, health_url, res)| {
                summarize_relay_health(id, Some(region), &health_url, res)
            })
            .collect();
        let healthy = relays
            .iter()
            .filter(|r| r.get("ok").and_then(Value::as_bool) == Some(true))
            .count();
        return Ok(json!({
            "relay": "all",
            "relays_healthy": healthy,
            "relays_total": relays.len(),
            "relays": relays,
        }));
    }

    if let Some(&(_key, id, region, base_url)) = CORE_RELAYS
        .iter()
        .find(|&&(k, id, _, _)| relay.eq_ignore_ascii_case(k) || relay.eq_ignore_ascii_case(id))
    {
        let health_url = format!("{base_url}/health");
        let res = fetch_https_json(&health_url, MESH_HTTP_TIMEOUT).await;
        return Ok(summarize_relay_health(id, Some(region), &health_url, res));
    }

    // Custom URL path: strictly validate https:// and block SSRF targets.
    let health_url = build_relay_health_url(relay)?;
    let res = fetch_https_json(&health_url, MESH_HTTP_TIMEOUT).await;
    Ok(summarize_relay_health(relay, None, &health_url, res))
}

fn validate_mesh_region(region: &str) -> Result<(), String> {
    if region.is_empty()
        || region.len() > 32
        || !region
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(
            "invalid `region`: must be 1..=32 ASCII characters matching [a-z0-9-]".to_owned(),
        );
    }
    Ok(())
}

fn validate_mesh_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty()
        || domain.len() > 253
        || domain.starts_with('-')
        || !domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(
            "invalid `domain`: must be 1..=253 ASCII characters matching [a-zA-Z0-9.-] with no leading '-'"
                .to_owned(),
        );
    }
    Ok(())
}

fn validate_mesh_label(label: &str) -> Result<(), String> {
    if label.is_empty()
        || label.len() > 64
        || !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '.' | '-'))
    {
        return Err(
            "invalid `label`: must be 1..=64 ASCII characters matching [a-zA-Z0-9 _.-]".to_owned(),
        );
    }
    Ok(())
}

/// Implements `xrpl_mesh_join_guide`: returns up-to-date zero-port-forward and VPS relay
/// setup commands plus an executable step-by-step `agent_runbook` so a local AI agent
/// (Claude Code, Cursor, Codex, Antigravity) can set up and verify a Challenger Mesh relay.
pub fn tool_mesh_join_guide(args: &Value) -> Result<Value, String> {
    let platform = args
        .get("platform")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "macos" | "linux" | "windows" | "docker" | "vps"))
        .unwrap_or_else(|| "macos".to_owned());

    let mode = args
        .get("mode")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| {
            matches!(
                s.as_str(),
                "auto" | "zero_port_docker" | "native_light" | "vps_domain"
            )
        })
        .unwrap_or_else(|| {
            if platform == "vps" {
                "vps_domain".to_owned()
            } else if platform == "docker" || platform == "windows" {
                "zero_port_docker".to_owned()
            } else {
                "auto".to_owned()
            }
        });

    let domain = args
        .get("domain")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(d) = domain {
        validate_mesh_domain(d)?;
    }

    let region = args
        .get("region")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("community");
    validate_mesh_region(region)?;

    let label = args
        .get("label")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Community Relay");
    validate_mesh_label(label)?;

    let is_default_meta = region == "community" && label == "Community Relay";
    let docker_unix_cmd = if is_default_meta {
        "curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash".to_owned()
    } else {
        format!(
            "CHALLENGER_REGION={} CHALLENGER_LABEL=\"{}\" curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash",
            region,
            label.replace('"', "")
        )
    };
    let docker_windows_cmd = if is_default_meta {
        "irm https://challenger.lukejudges.com/install-relay.ps1 | iex".to_owned()
    } else {
        format!(
            "$env:CHALLENGER_REGION='{region}'; $env:CHALLENGER_LABEL='{}'; irm https://challenger.lukejudges.com/install-relay.ps1 | iex",
            label.replace('\'', "")
        )
    };

    let light_install =
        "cargo install --git https://github.com/LJ-XRPL/challenger xrpl-light-client --force";
    let native_zero_port_cmd = "challenger-light --join-mesh";
    let native_custom_domain_cmd = domain.map(|d| {
        format!("challenger-light --join-mesh --mesh-listen 0.0.0.0:8080 --mesh-url https://{d}")
    });

    let recommended_command = match (platform.as_str(), mode.as_str()) {
        ("windows", _) => docker_windows_cmd.clone(),
        ("vps", _) | (_, "vps_domain") => {
            let d = domain.unwrap_or("relay.yourdomain.com");
            format!("bash scripts/deploy-regional-relay.sh {d} {region}")
        }
        (_, "native_light") => format!("{light_install} && {native_zero_port_cmd}"),
        _ => docker_unix_cmd.clone(),
    };

    let platform_notes = match platform.as_str() {
        "macos" => "Zero-port-forward recommended: run the 1-click Docker + Cloudflare Tunnel installer (no router port forwarding, home IP hidden), OR install `cloudflared` (`brew install cloudflared`) and run `challenger-light --join-mesh` which auto-spawns a Cloudflare Quick Tunnel. Press `r` in the TUI at any time to toggle relay mode live.",
        "windows" => "Zero-port-forward recommended: with Docker Desktop running, execute the PowerShell 1-click community relay installer (`install-relay.ps1`). It binds privately inside Docker and routes via outbound Cloudflare Quick Tunnel with zero open ports.",
        "vps" => "For a VPS with a public IP and domain, point an A/AAAA record at your server with ports 80/443 open and use `deploy/relay/docker-compose.yml` (Caddy handles TLS automatically) or `scripts/deploy-regional-relay.sh`.",
        "docker" => "Runs `challenger-light` + `cloudflared` on an isolated private Docker bridge (`challenger-mesh-net`) with safe home caps (500 max clients, 60 proofs/min/IP, 1200 proofs/min total) and zero exposed router ports.",
        _ => "Zero-port-forward recommended on Linux: run the 1-click Docker + Cloudflare Tunnel installer (`install-relay.sh`), OR install `cloudflared` and run `challenger-light --join-mesh` (auto-spawns Quick Tunnel). For a headless Linux VPS with a public domain, use `mode: \"vps_domain\"`.",
    };

    let background_service = match platform.as_str() {
        "macos" => json!({
            "type": "launchd",
            "path": "~/Library/LaunchAgents/com.challenger.relay.plist",
            "hint": "Use `docker run -d --restart unless-stopped` (Docker mode) or a LaunchAgent running `challenger-light --join-mesh --headless` so the relay survives closing the terminal."
        }),
        "windows" => json!({
            "type": "docker_restart_policy",
            "hint": "Enable 'Start Docker Desktop when you sign in' and run the relay + cloudflared containers with `--restart unless-stopped`."
        }),
        _ => json!({
            "type": "systemd",
            "path": "~/.config/systemd/user/challenger-relay.service",
            "hint": "Run `challenger-light --join-mesh --headless` under `systemd --user` (with `loginctl enable-linger $USER`) or run Docker containers with `--restart unless-stopped`."
        }),
    };

    Ok(json!({
        "platform": platform,
        "mode": mode,
        "domain": domain,
        "region": region,
        "label": label,
        "mesh_endpoint": MESH_WS_ENDPOINT,
        "mesh_transport": "websocket-only",
        "recommended_command": recommended_command,
        "platform_notes": platform_notes,
        "zero_port_docker": {
            "macos_linux_command": docker_unix_cmd,
            "windows_powershell_command": docker_windows_cmd,
            "requirements": "Docker Desktop (macOS/Windows) or Docker Engine (Linux). Zero open router ports, zero domain required, home IP hidden behind outbound Cloudflare Quick Tunnel.",
            "safe_home_caps": {
                "max_clients": 500,
                "proofs_per_min_per_ip": 60,
                "proofs_per_min_total": 1200
            }
        },
        "challenger_light": {
            "install_command": light_install,
            "join_mesh_zero_port": native_zero_port_cmd,
            "join_mesh_custom_domain": native_custom_domain_cmd,
            "auto_tunnel_note": "When `cloudflared` is on PATH, `challenger-light --join-mesh` automatically spawns an outbound Cloudflare Quick Tunnel and self-registers its `https://*.trycloudflare.com` URL into the mesh.",
            "live_tui_toggle": "Press `r` inside the `challenger-light` TUI to toggle built-in mesh relay mode on/off live without restarting."
        },
        "background_service": background_service,
        "self_registration_api": {
            "endpoint": "POST https://challenger.lukejudges.com/api/mesh/register",
            "method": "POST",
            "content_type": "application/json",
            "description": "Ed25519-signed operator self-registration into the live `challenger-network-v1` directory. Probed automatically every 15s and routed by Mini-Jev once healthy.",
            "example_payload": {
                "id": format!("{region}-community-relay"),
                "url": format!("https://{}", domain.unwrap_or("your-tunnel.trycloudflare.com")),
                "region": region,
                "kind": "relay",
                "pub_key_hex": "<64-hex-char Ed25519 public key>",
                "timestamp": "<unix_secs>",
                "sig_hex": "<128-hex-char Ed25519 signature>"
            }
        },
        "cloud_chat_fallback": {
            "when_to_use": "Use this whenever you are a cloud AI (Claude.ai web/mobile, ChatGPT, or an ephemeral cloud sandbox) without direct shell access to the user's own computer. NEVER try to run a relay inside a temporary cloud container—give the user the matching one-liner below for their real machine instead.",
            "copy_paste_one_liners": {
                "macos_or_linux_docker": docker_unix_cmd,
                "windows_powershell_docker": docker_windows_cmd,
                "macos_or_linux_native": format!("{light_install} && {native_zero_port_cmd}"),
            },
            "next_step_for_user": "Run the one-liner in your own Terminal (macOS/Linux) or PowerShell (Windows), then paste the printed `https://*.trycloudflare.com` URL back here and I will verify it live with `xrpl_mesh_relay_health` and `xrpl_mesh_status`."
        },
        "agent_runbook": [
            {
                "step": 0,
                "action": "check_if_local_or_cloud",
                "description": "First determine whether your terminal runs on the user's actual persistent machine (Claude Code, Cursor, Codex, Antigravity) or inside a temporary cloud sandbox (Claude.ai, ChatGPT). If you are in a cloud/ephemeral container, SKIP local execution and immediately give the user `cloud_chat_fallback.copy_paste_one_liners` for their OS, then ask them to paste back the `https://*.trycloudflare.com` URL so you can run steps 4–5."
            },
            {
                "step": 1,
                "action": "detect_environment",
                "description": "(Local agents only) Run read-only checks on the user's machine: OS/arch (`uname -sm` or Windows PowerShell `$PSVersionTable`), Docker availability (`docker info`), `cloudflared --version`, and `challenger-light --version`."
            },
            {
                "step": 2,
                "action": "confirm_plan",
                "description": "(Local agents only) Default to zero-port-forward mode (no domain or router changes). Ask the user to confirm Docker vs. native `challenger-light --join-mesh`, foreground vs. background service, and optional region/label."
            },
            {
                "step": 3,
                "action": "install_and_launch",
                "description": "(Local agents only) Run the chosen installer or `challenger-light --join-mesh`, and capture the live public `https://*.trycloudflare.com` (or custom domain) URL from startup output."
            },
            {
                "step": 4,
                "action": "verify_relay_health",
                "description": "Call MCP tool `xrpl_mesh_relay_health` with `relay: \"<live-https-url>\"` to confirm `/health` is reachable, peers > 0, and validated ledger seq is advancing."
            },
            {
                "step": 5,
                "action": "verify_mesh_registration",
                "description": "Wait ~15s and call MCP tool `xrpl_mesh_status` to confirm the relay appears in `network.json` and is eligible for Mini-Jev routing. Provide the user exact stop/uninstall commands."
            }
        ],
        "tui_hotkeys": {
            "g": "Node Arcade — Chain Runner (Snake), Mempool Drop (Tetris), Quorum Breaker (Breakout), Sybil Invaders (Space Invaders)",
            "r": "Live Relay toggle on `challenger-light` (enable/disable built-in --join-mesh relay)",
            "m": "Mesh Relay Fleet panel on `challenger tui`",
            "t": "Cycle TUI Themes",
            "s": "Scope / Stats view",
            "u": "UNL Validators panel",
            "n": "Peers / Network overlay panel",
            "l": "Logs / Board view",
            "p": "Pause / Resume live stream",
            "?": "Help overlay",
            "q": "Quit"
        }
    }))
}

/// Implements `xrpl_submit_preflight`: key-free local + optional live-RPC pre-flight
/// validation of a hex-encoded signed canonical XRPL `tx_blob`. Never broadcasts!
pub async fn tool_submit_preflight(rpc: Option<&RpcClient>, args: &Value) -> Result<Value, String> {
    let tx_blob = args.get("tx_blob").and_then(Value::as_str).ok_or_else(|| {
        "missing required parameter `tx_blob` (hex-encoded signed XRPL transaction)".to_owned()
    })?;

    let trimmed = tx_blob.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TX_BLOB_BYTES * 2 {
        return Ok(preflight_result(
            false,
            "temMALFORMED",
            -299,
            "tx_blob is empty or exceeds the 7 KB size limit.",
            None,
            None,
            None,
            None,
            None,
            json!({
                "hex_decoded": false,
                "canonical_stobject": false,
                "signature_valid": false,
                "rpc_checked": false,
            }),
        ));
    }

    let Ok(raw_tx) = hex::decode(trimmed) else {
        return Ok(preflight_result(
            false,
            "temMALFORMED",
            -299,
            "Malformed hex tx_blob.",
            None,
            None,
            None,
            None,
            None,
            json!({
                "hex_decoded": false,
                "canonical_stobject": false,
                "signature_valid": false,
                "rpc_checked": false,
            }),
        ));
    };

    let tx_obj = match deserialize(&raw_tx) {
        Ok(obj) => obj,
        Err(e) => {
            return Ok(preflight_result(
                false,
                "temMALFORMED",
                -299,
                &format!("Invalid canonical XRPL transaction: {e}"),
                None,
                None,
                None,
                None,
                None,
                json!({
                    "hex_decoded": true,
                    "canonical_stobject": false,
                    "signature_valid": false,
                    "rpc_checked": false,
                }),
            ));
        }
    };

    let tx_hash = hex::encode_upper(sha512_half_prefixed(HashPrefix::TransactionId, &[&raw_tx]));
    let tx_type_enum = tx_obj
        .get_u16(&sf::TRANSACTION_TYPE)
        .and_then(TransactionType::from_u16);
    let tx_type = tx_type_enum.map(|t| t.name().to_owned());
    let sequence = tx_obj.get_u32(&sf::SEQUENCE);
    let ticket_sequence = tx_obj.get_u32(&sf::TICKET_SEQUENCE);
    let last_ledger_seq = tx_obj.get_u32(&sf::LAST_LEDGER_SEQUENCE);

    if matches!(
        tx_type_enum,
        Some(
            TransactionType::EnableAmendment | TransactionType::SetFee | TransactionType::UNLModify
        )
    ) {
        return Ok(preflight_result(
            false,
            "temINVALID",
            -271,
            "Pseudo-transactions cannot be submitted by clients.",
            Some(tx_hash),
            tx_type,
            tx_obj.get_account(&sf::ACCOUNT).map(|a| a.to_base58()),
            None,
            sequence,
            json!({
                "hex_decoded": true,
                "canonical_stobject": true,
                "signature_valid": false,
                "rpc_checked": false,
            }),
        ));
    }

    let Some(account_id) = tx_obj.get_account(&sf::ACCOUNT) else {
        return Ok(preflight_result(
            false,
            "temMALFORMED",
            -299,
            "Transaction missing required Account field.",
            Some(tx_hash),
            tx_type,
            None,
            None,
            sequence,
            json!({
                "hex_decoded": true,
                "canonical_stobject": true,
                "signature_valid": false,
                "rpc_checked": false,
            }),
        ));
    };
    let account_str = account_id.to_base58();

    let Some(fee_amt) = tx_obj.get_amount(&sf::FEE) else {
        return Ok(preflight_result(
            false,
            "temMALFORMED",
            -299,
            "Transaction missing required Fee field.",
            Some(tx_hash),
            tx_type,
            Some(account_str),
            None,
            sequence,
            json!({
                "hex_decoded": true,
                "canonical_stobject": true,
                "signature_valid": false,
                "rpc_checked": false,
            }),
        ));
    };

    let fee_drops = match fee_amt {
        STAmount::Xrp {
            drops,
            negative: false,
        } => drops,
        _ => {
            return Ok(preflight_result(
                false,
                "temBAD_FEE",
                -295,
                "Invalid fee, negative or not XRP.",
                Some(tx_hash),
                tx_type,
                Some(account_str),
                None,
                sequence,
                json!({
                    "hex_decoded": true,
                    "canonical_stobject": true,
                    "signature_valid": false,
                    "rpc_checked": false,
                }),
            ));
        }
    };

    // Signature verification: single-sig via `verify_transaction_signature`, or
    // multi-sig via cryptographic verification of every `Signer` entry against `HashPrefix::TxMultiSign`.
    let sig_mode: &str;
    let mut multisig_signer_count: usize = 0;
    if let Some(sig) = tx_obj.get_vl(&sf::TXN_SIGNATURE) {
        sig_mode = "single_sig";
        let sig_invalid_msg = if tx_obj.contains(&sf::SIGNERS) {
            Some("Malformed: Transaction cannot contain both TxnSignature and Signers.")
        } else if sig.is_empty() || sig.len() > 72 {
            Some("Malformed: Invalid TxnSignature length.")
        } else if let Some(pk) = tx_obj.get_vl(&sf::SIGNING_PUB_KEY) {
            if pk.len() != 33 {
                Some("Malformed: Invalid SigningPubKey length (expected 33 bytes).")
            } else {
                match verify_transaction_signature(&tx_obj) {
                    Ok(true) => None,
                    Ok(false) | Err(_) => Some("Malformed: Bad signature."),
                }
            }
        } else {
            Some("Malformed: Missing SigningPubKey for single-signed transaction.")
        };

        if let Some(msg) = sig_invalid_msg {
            return Ok(preflight_result(
                false,
                "temBAD_SIGNATURE",
                -282,
                msg,
                Some(tx_hash),
                tx_type,
                Some(account_str),
                Some(fee_drops),
                sequence,
                json!({
                    "hex_decoded": true,
                    "canonical_stobject": true,
                    "signature_mode": sig_mode,
                    "signature_valid": false,
                    "rpc_checked": false,
                }),
            ));
        }
    } else if let Some(signers) = tx_obj.get_array(&sf::SIGNERS) {
        sig_mode = "multi_sig";
        let multi_sig_invalid_msg: Option<String> = (|| {
            match tx_obj.get_vl(&sf::SIGNING_PUB_KEY) {
                Some([]) => {}
                Some(_) => {
                    return Some(
                        "Malformed: Multi-sign transaction must have empty SigningPubKey."
                            .to_owned(),
                    );
                }
                None => {
                    return Some(
                        "Malformed: Multi-sign transaction missing SigningPubKey.".to_owned(),
                    );
                }
            }
            if signers.is_empty() {
                return Some(
                    "Malformed: Multi-sign transaction has empty Signers array.".to_owned(),
                );
            }
            if signers.len() > xrpl_tx_engine::K_MAX_MULTI_SIGNERS {
                return Some(format!(
                    "Malformed: Multi-sign transaction exceeds maximum of {} signers.",
                    xrpl_tx_engine::K_MAX_MULTI_SIGNERS
                ));
            }
            let mut prev_signer: Option<[u8; 20]> = None;
            for (idx, (wrapper, signer)) in signers.iter().enumerate() {
                if *wrapper != sf::SIGNER {
                    return Some(format!("Malformed: Signers[{idx}] is not a Signer object."));
                }
                let Some(signer_acct) = signer.get_account(&sf::ACCOUNT) else {
                    return Some(format!("Malformed: Signers[{idx}] missing Account."));
                };
                if signer_acct == account_id {
                    return Some(format!(
                        "Malformed: Signers[{idx}] ({}) cannot be the transaction Account itself.",
                        signer_acct.to_base58()
                    ));
                }
                let signer_bytes = *signer_acct.as_bytes();
                if let Some(prev) = prev_signer {
                    if signer_bytes <= prev {
                        return Some(format!(
                            "Malformed: Signers array must be strictly sorted by ascending AccountId with no duplicates (at Signers[{idx}] {}).",
                            signer_acct.to_base58()
                        ));
                    }
                }
                prev_signer = Some(signer_bytes);
                let Some(pk_bytes) = signer.get_vl(&sf::SIGNING_PUB_KEY) else {
                    return Some(format!("Malformed: Signers[{idx}] missing SigningPubKey."));
                };
                let Ok(pk) = PublicKey::from_slice(pk_bytes) else {
                    return Some(format!(
                        "Malformed: Signers[{idx}] has invalid SigningPubKey."
                    ));
                };
                let Some(sig_bytes) = signer.get_vl(&sf::TXN_SIGNATURE) else {
                    return Some(format!("Malformed: Signers[{idx}] missing TxnSignature."));
                };
                if sig_bytes.is_empty() || sig_bytes.len() > 72 {
                    return Some(format!(
                        "Malformed: Signers[{idx}] has invalid TxnSignature length."
                    ));
                }
                match verify_multisigner(&tx_obj, &signer_acct, &pk, sig_bytes) {
                    Ok(true) => {}
                    Ok(false) | Err(_) => {
                        return Some(format!(
                            "Malformed: Signers[{idx}] ({}) has invalid multi-signature.",
                            signer_acct.to_base58()
                        ));
                    }
                }
            }
            None
        })();

        if let Some(msg) = multi_sig_invalid_msg {
            return Ok(preflight_result(
                false,
                "temBAD_SIGNATURE",
                -282,
                &msg,
                Some(tx_hash),
                tx_type,
                Some(account_str),
                Some(fee_drops),
                sequence,
                json!({
                    "hex_decoded": true,
                    "canonical_stobject": true,
                    "signature_mode": sig_mode,
                    "signature_valid": false,
                    "rpc_checked": false,
                }),
            ));
        }
        multisig_signer_count = signers.len();
    } else {
        return Ok(preflight_result(
            false,
            "temBAD_SIGNATURE",
            -282,
            "Unsigned transaction rejected (missing TxnSignature and Signers).",
            Some(tx_hash),
            tx_type,
            Some(account_str),
            Some(fee_drops),
            sequence,
            json!({
                "hex_decoded": true,
                "canonical_stobject": true,
                "signature_mode": "unsigned",
                "signature_valid": false,
                "rpc_checked": false,
            }),
        ));
    }

    // Optional live RPC contextual checks (gracefully skipped if RPC is unavailable).
    let mut rpc_checked = false;
    let mut open_ledger_fee: u64 = DEFAULT_MIN_FEE_DROPS;
    let mut validated_seq: Option<u64> = None;
    let mut acct_seq: Option<u32> = None;
    let mut acct_balance_drops: Option<u64> = None;
    let mut acct_rpc_error: Option<(String, String)> = None;
    let mut acct_transport_error: Option<String> = None;

    if let Some(client) = rpc {
        let (fee_res, ledger_res, acct_res) = tokio::join!(
            client.call("fee", json!({})),
            client.call("ledger_closed", json!({})),
            client.call(
                "account_info",
                json!({ "account": account_str, "ledger_index": "validated" })
            ),
        );

        if let Ok(f) = fee_res {
            rpc_checked = true;
            if let Some(olf) = f
                .pointer("/drops/open_ledger_fee")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<u64>().ok())
            {
                open_ledger_fee = olf.max(DEFAULT_MIN_FEE_DROPS);
            }
        }
        if let Ok(l) = ledger_res {
            rpc_checked = true;
            validated_seq = l.get("ledger_index").and_then(Value::as_u64);
        }
        match acct_res {
            Ok(a) => {
                rpc_checked = true;
                if let Some(ad) = a.get("account_data") {
                    acct_seq = ad
                        .get("Sequence")
                        .and_then(Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok());
                    acct_balance_drops = ad
                        .get("Balance")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse::<u64>().ok());
                } else {
                    acct_transport_error =
                        Some("account_info response missing `account_data`".to_owned());
                }
            }
            Err(RpcClientError::Rpc { code, message }) => {
                rpc_checked = true;
                acct_rpc_error = Some((code, message));
            }
            Err(err) => {
                acct_transport_error = Some(err.to_string());
            }
        }
    }

    let required_fee_drops = if multisig_signer_count > 0 {
        open_ledger_fee.saturating_mul(1 + multisig_signer_count as u64)
    } else {
        open_ledger_fee
    };

    let checks = json!({
        "hex_decoded": true,
        "canonical_stobject": true,
        "signature_mode": sig_mode,
        "signature_valid": true,
        "rpc_checked": rpc_checked,
        "open_ledger_fee_drops": open_ledger_fee,
        "required_fee_drops": required_fee_drops,
        "validated_ledger_seq": validated_seq,
        "account_sequence": acct_seq,
        "account_balance_drops": acct_balance_drops,
        "account_info_error": acct_rpc_error.as_ref().map(|(c, _)| c.as_str()),
        "ticket_sequence": ticket_sequence,
        "last_ledger_sequence": last_ledger_seq,
    });

    // 0. Account existence / account_info RPC error checks.
    if let Some((code, message)) = acct_rpc_error {
        if code == "actNotFound" {
            return Ok(preflight_result(
                false,
                "terNO_ACCOUNT",
                -96,
                &format!(
                    "Account {account_str} not found on validated ledger ({code}: {message})."
                ),
                Some(tx_hash),
                tx_type,
                Some(account_str),
                Some(fee_drops),
                sequence,
                checks,
            ));
        }
        return Ok(preflight_result(
            false,
            "tefFAILURE",
            -199,
            &format!("account_info RPC error `{code}`: {message}"),
            Some(tx_hash),
            tx_type,
            Some(account_str),
            Some(fee_drops),
            sequence,
            checks,
        ));
    }
    if let Some(err_msg) = acct_transport_error {
        return Ok(preflight_result(
            false,
            "terRETRY",
            -99,
            &format!("account_info RPC check failed: {err_msg}"),
            Some(tx_hash),
            tx_type,
            Some(account_str),
            Some(fee_drops),
            sequence,
            checks,
        ));
    }

    // 1. Fee >= required_fee_drops (for multi-sig: (1 + signers.len()) * open_ledger_fee).
    if fee_drops < required_fee_drops {
        return Ok(preflight_result(
            false,
            "telINSUF_FEE_P",
            -394,
            &format!(
                "Fee of {fee_drops} drops is below minimum required {required_fee_drops} drops."
            ),
            Some(tx_hash),
            tx_type,
            Some(account_str),
            Some(fee_drops),
            sequence,
            checks,
        ));
    }

    // 2. LastLedgerSequence > validated_seq (next open ledger is validated_seq + 1).
    if let (Some(lls), Some(vseq)) = (last_ledger_seq, validated_seq) {
        if u64::from(lls) <= vseq {
            return Ok(preflight_result(
                false,
                "tefMAX_LEDGER",
                -187,
                &format!(
                    "LastLedgerSequence {lls} has already passed (latest closed ledger is {vseq}; next open ledger is {}).",
                    vseq.saturating_add(1)
                ),
                Some(tx_hash),
                tx_type,
                Some(account_str),
                Some(fee_drops),
                sequence,
                checks,
            ));
        }
    }

    // 3. Sequence validation (Sequence == 0 is only valid when TicketSequence is present).
    if ticket_sequence.is_none() {
        if sequence == Some(0) {
            return Ok(preflight_result(
                false,
                "tefPAST_SEQ",
                -190,
                "Sequence 0 is invalid without TicketSequence.",
                Some(tx_hash),
                tx_type,
                Some(account_str),
                Some(fee_drops),
                sequence,
                checks,
            ));
        }
        if let (Some(seq), Some(live_seq)) = (sequence, acct_seq) {
            if seq < live_seq {
                return Ok(preflight_result(
                    false,
                    "tefPAST_SEQ",
                    -190,
                    &format!("Sequence {seq} has already passed (account sequence is {live_seq})."),
                    Some(tx_hash),
                    tx_type,
                    Some(account_str),
                    Some(fee_drops),
                    sequence,
                    checks,
                ));
            }
            if seq > live_seq.saturating_add(MAX_PRE_SEQ_GAP) {
                return Ok(preflight_result(
                    false,
                    "terPRE_SEQ",
                    -92,
                    &format!("Sequence {seq} is too far ahead of account sequence {live_seq}."),
                    Some(tx_hash),
                    tx_type,
                    Some(account_str),
                    Some(fee_drops),
                    sequence,
                    checks,
                ));
            }
        }
    }

    // 4. XRP Payment balance check.
    if tx_obj.get_u16(&sf::TRANSACTION_TYPE) == Some(TransactionType::Payment as u16) {
        if let (
            Some(STAmount::Xrp {
                drops: amt_drops,
                negative: false,
            }),
            Some(balance),
        ) = (tx_obj.get_amount(&sf::AMOUNT), acct_balance_drops)
        {
            let needed = fee_drops.saturating_add(amt_drops);
            if balance < needed {
                return Ok(preflight_result(
                    false,
                    "tecUNFUNDED_PAYMENT",
                    104,
                    &format!(
                        "Insufficient XRP balance ({balance} drops) for payment of {amt_drops} drops plus {fee_drops} drops fee."
                    ),
                    Some(tx_hash),
                    tx_type,
                    Some(account_str),
                    Some(fee_drops),
                    sequence,
                    checks,
                ));
            }
        }
    }

    Ok(preflight_result(
        true,
        "tesSUCCESS",
        0,
        if rpc_checked {
            "Transaction passed local cryptographic and live-RPC pre-flight validation (not broadcast)."
        } else {
            "Transaction passed local cryptographic pre-flight validation (live RPC checks skipped; not broadcast)."
        },
        Some(tx_hash),
        tx_type,
        Some(account_str),
        Some(fee_drops),
        sequence,
        checks,
    ))
}

#[allow(clippy::too_many_arguments)]
fn preflight_result(
    valid: bool,
    engine_result: &str,
    engine_result_code: i32,
    engine_result_message: &str,
    tx_hash: Option<String>,
    tx_type: Option<String>,
    account: Option<String>,
    fee_drops: Option<u64>,
    sequence: Option<u32>,
    checks: Value,
) -> Value {
    json!({
        "valid": valid,
        "broadcast": false,
        "engine_result": engine_result,
        "engine_result_code": engine_result_code,
        "engine_result_message": engine_result_message,
        "tx_hash": tx_hash,
        "tx_type": tx_type,
        "account": account,
        "fee_drops": fee_drops,
        "sequence": sequence,
        "checks": checks,
    })
}

/// Implements `xrpl_validator_perf`: fetches Challenger Mainnet's live validator and
/// Bonneville performance telemetry from `live.json` via the SSRF-safe HTTPS client.
pub async fn tool_validator_perf(args: &Value) -> Result<Value, String> {
    let live_url = args
        .get("live_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_LIVE_PERF_URL);

    let live = fetch_https_json(live_url, MESH_HTTP_TIMEOUT).await?;
    let node = live.get("node").unwrap_or(&Value::Null);
    let pitwall = live.get("pitwall").unwrap_or(&Value::Null);
    let xrpscan = live.get("xrpscan").unwrap_or(&Value::Null);

    let close_ms = node
        .get("close_ms")
        .or_else(|| node.get("prev_round_ms"))
        .cloned()
        .unwrap_or(Value::Null);
    let bonneville_last_apply_ms = node
        .get("bonneville_last_apply_ms")
        .or_else(|| pitwall.get("apply_ms"))
        .cloned()
        .unwrap_or(Value::Null);

    Ok(json!({
        "live_url": live_url,
        "ts": live.get("ts"),
        "state": node.get("server_state"),
        "proposing": node.get("proposing"),
        "synched": node.get("synched"),
        "ledger_seq": node.get("ledger_seq"),
        "prev_ledger_hash": node.get("prev_ledger_hash"),
        "complete_ledgers": node.get("complete_ledgers"),
        "peers": node.get("peers"),
        "quorum": node.get("quorum"),
        "lag": pitwall.get("lag"),
        "close_ms": close_ms,
        "close_phases": node.get("close_phases"),
        "bonneville_last_apply_ms": bonneville_last_apply_ms,
        "agreement": {
            "1h": xrpscan.get("agreement_1h"),
            "24h": xrpscan.get("agreement_24h"),
            "30d": xrpscan.get("agreement_30day"),
        },
        "pitwall": {
            "ledgers": pitwall.get("ledgers"),
            "total_matched": pitwall.get("total_matched"),
            "total_txs": pitwall.get("total_txs"),
            "total_diverged": pitwall.get("total_diverged"),
            "apply_ms": pitwall.get("apply_ms"),
            "lag": pitwall.get("lag"),
            "uptime_s": pitwall.get("uptime_s"),
        },
        "uptime_summary": {
            "node_uptime_s": node.get("uptime_s"),
            "pitwall_uptime_s": pitwall.get("uptime_s"),
            "unl": xrpscan.get("unl"),
            "master_key": xrpscan.get("master_key"),
            "leaderboard": live.get("uptime_leaderboard"),
        }
    }))
}

fn decode_hex_32(label: &str, raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(format!("{label} must be a 64-character hex string"));
    }
    let bytes = hex::decode(trimmed).map_err(|_| format!("{label} contains invalid hex"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Implements `xrpl_verify_proof`: cryptographically verifies a 16-way XRPL SHAMap Merkle
/// proof in-process using `xrpl_shamap::verify_proof_extract` (zero trust).
pub async fn tool_verify_proof(args: &Value) -> Result<Value, String> {
    let root_hex = args
        .get("root_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            "missing required parameter `root_hash` (64-hex account_hash or transaction_hash)"
                .to_owned()
        })?;
    let key_hex = args.get("key").and_then(Value::as_str).ok_or_else(|| {
        "missing required parameter `key` (64-hex leaf keylet or tx_hash)".to_owned()
    })?;
    let proof_arr = args
        .get("proof_nodes")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "missing required parameter `proof_nodes` (array of hex-encoded SHAMap wire nodes)"
                .to_owned()
        })?;

    let root_norm = root_hex.trim().to_ascii_uppercase();
    let key_norm = key_hex.trim().to_ascii_uppercase();

    let root_bytes = match decode_hex_32("root_hash", &root_norm) {
        Ok(b) => b,
        Err(e) => {
            return Ok(json!({
                "verified": false,
                "root_hash": root_norm,
                "key": key_norm,
                "leaf_hex": Value::Null,
                "error": e,
            }));
        }
    };
    let key_bytes = match decode_hex_32("key", &key_norm) {
        Ok(b) => b,
        Err(e) => {
            return Ok(json!({
                "verified": false,
                "root_hash": root_norm,
                "key": key_norm,
                "leaf_hex": Value::Null,
                "error": e,
            }));
        }
    };

    const MAX_PROOF_NODES: usize = 64;
    const MAX_PROOF_NODE_BYTES: usize = 16 * 1024;
    const MAX_PROOF_TOTAL_BYTES: usize = 256 * 1024;

    if proof_arr.is_empty() {
        return Ok(json!({
            "verified": false,
            "root_hash": root_norm,
            "key": key_norm,
            "leaf_hex": Value::Null,
            "error": "proof_nodes must not be empty",
        }));
    }
    if proof_arr.len() > MAX_PROOF_NODES {
        return Ok(json!({
            "verified": false,
            "root_hash": root_norm,
            "key": key_norm,
            "leaf_hex": Value::Null,
            "error": format!("proof_nodes length {} exceeds maximum {MAX_PROOF_NODES}", proof_arr.len()),
        }));
    }

    let mut nodes = Vec::with_capacity(proof_arr.len());
    let mut total_bytes: usize = 0;
    for (idx, item) in proof_arr.iter().enumerate() {
        let Some(h) = item.as_str() else {
            return Ok(json!({
                "verified": false,
                "root_hash": root_norm,
                "key": key_norm,
                "leaf_hex": Value::Null,
                "error": format!("proof_nodes[{idx}] must be a hex string"),
            }));
        };
        let trimmed = h.trim();
        if trimmed.len() > MAX_PROOF_NODE_BYTES * 2 {
            return Ok(json!({
                "verified": false,
                "root_hash": root_norm,
                "key": key_norm,
                "leaf_hex": Value::Null,
                "error": format!("proof_nodes[{idx}] exceeds maximum node size ({MAX_PROOF_NODE_BYTES} bytes)"),
            }));
        }
        let bytes = match hex::decode(trimmed) {
            Ok(b) => b,
            Err(_) => {
                return Ok(json!({
                    "verified": false,
                    "root_hash": root_norm,
                    "key": key_norm,
                    "leaf_hex": Value::Null,
                    "error": format!("proof_nodes[{idx}] contains invalid hex"),
                }));
            }
        };
        total_bytes = total_bytes.saturating_add(bytes.len());
        if total_bytes > MAX_PROOF_TOTAL_BYTES {
            return Ok(json!({
                "verified": false,
                "root_hash": root_norm,
                "key": key_norm,
                "leaf_hex": Value::Null,
                "error": format!("total proof_nodes size exceeds maximum ({MAX_PROOF_TOTAL_BYTES} bytes)"),
            }));
        }
        nodes.push(bytes);
    }

    let proof_depth = nodes.len();
    let verify_res = tokio::task::spawn_blocking(move || {
        xrpl_shamap::verify_proof_extract(&root_bytes, &key_bytes, &nodes)
    })
    .await
    .map_err(|e| format!("proof verification task failed: {e}"))?;

    match verify_res {
        Ok(leaf) => Ok(json!({
            "verified": true,
            "root_hash": root_norm,
            "key": key_norm,
            "leaf_hex": hex::encode_upper(&leaf),
            "leaf_bytes": leaf.len(),
            "proof_depth": proof_depth,
            "error": Value::Null,
        })),
        Err(e) => Ok(json!({
            "verified": false,
            "root_hash": root_norm,
            "key": key_norm,
            "leaf_hex": Value::Null,
            "error": e.to_string(),
        })),
    }
}

/// Implements `xrpl_lakehouse_status`: fetches the Challenger Lakehouse (`challenger-archive` v3)
/// manifest over SSRF-hardened HTTPS and summarizes full-history archive coverage and mirror commands.
pub async fn tool_lakehouse_status(args: &Value) -> Result<Value, String> {
    let custom_url = args
        .get("manifest_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (source_url, manifest) = if let Some(u) = custom_url {
        let m = fetch_https_json(u, MESH_HTTP_TIMEOUT).await?;
        (u.to_owned(), m)
    } else {
        match fetch_https_json(DEFAULT_LAKEHOUSE_MANIFEST_URL, MESH_HTTP_TIMEOUT).await {
            Ok(m) => (DEFAULT_LAKEHOUSE_MANIFEST_URL.to_owned(), m),
            Err(primary_err) => {
                match fetch_https_json(FALLBACK_LAKEHOUSE_MANIFEST_URL, MESH_HTTP_TIMEOUT).await {
                    Ok(m) => (FALLBACK_LAKEHOUSE_MANIFEST_URL.to_owned(), m),
                    Err(fallback_err) => {
                        return Err(format!(
                            "failed to fetch Lakehouse manifest from primary ({primary_err}) and edge fallback ({fallback_err})"
                        ));
                    }
                }
            }
        }
    };

    Ok(json!({
        "manifest_url": source_url,
        "edge_ledger_endpoint": format!("{DEFAULT_LAKEHOUSE_EDGE_URL}/<ledger_index>"),
        "format": manifest.get("format").cloned().unwrap_or_else(|| json!("CHALPACK v3")),
        "pack_size": manifest.get("pack_size").cloned().unwrap_or_else(|| json!(1000)),
        "earliest_ledger": manifest.get("earliest_ledger").or_else(|| manifest.get("min_ledger")),
        "latest_ledger": manifest.get("latest_ledger").or_else(|| manifest.get("max_ledger")),
        "total_packs": manifest.get("total_packs").or_else(|| manifest.get("packs_count")),
        "total_ledgers": manifest.get("total_ledgers"),
        "updated_at": manifest.get("updated_at").or_else(|| manifest.get("ts")),
        "mirror_command": "challenger-archive --from-archive https://archive.lukejudges.com --from 32571 --to <latest>",
        "manifest": manifest,
    }))
}

/// Implements `xrpl_lakehouse_ledger`: fetches an immutable historical XRPL ledger directly from
/// the Challenger Lakehouse edge (`https://mesh.lukejudges.com/archive/ledger/{seq}`).
pub async fn tool_lakehouse_ledger(args: &Value) -> Result<Value, String> {
    let ledger_index = args
        .get("ledger_index")
        .and_then(Value::as_u64)
        .ok_or_else(|| "missing required integer parameter `ledger_index` (>= 32570)".to_owned())?;
    if ledger_index < 32_570 {
        return Err("`ledger_index` must be >= 32570 (XRPL Mainnet genesis)".to_owned());
    }
    let include_txs = args
        .get("include_transactions")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let max_txs = args
        .get("max_transactions")
        .and_then(Value::as_u64)
        .unwrap_or(50)
        .min(200) as usize;

    let base = args
        .get("archive_base_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_LAKEHOUSE_EDGE_URL)
        .trim_end_matches('/');

    let url = format!("{base}/{ledger_index}");
    let body =
        fetch_https_json_with_limit(&url, MESH_HTTP_TIMEOUT, MAX_LAKEHOUSE_RESPONSE_BYTES).await?;
    Ok(format_lakehouse_ledger_response(
        &url,
        ledger_index,
        include_txs,
        max_txs,
        body,
    ))
}

fn format_lakehouse_ledger_response(
    url: &str,
    ledger_index: u64,
    include_txs: bool,
    max_txs: usize,
    body: Value,
) -> Value {
    let res = body.get("result").cloned().unwrap_or(body);

    let all_txs = res
        .get("transactions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let total_tx_count = res
        .get("tx_count")
        .and_then(Value::as_u64)
        .unwrap_or(all_txs.len() as u64);

    let truncated = include_txs && all_txs.len() > max_txs;
    let transactions = if include_txs {
        Value::Array(all_txs.into_iter().take(max_txs).collect())
    } else {
        Value::Null
    };

    json!({
        "source_url": url,
        "ledger_index": res.get("ledger_index").cloned().unwrap_or_else(|| json!(ledger_index)),
        "validated": false,
        "verified_by_proof": false,
        "header_hex": res.get("header_hex"),
        "tx_count": total_tx_count,
        "transactions_returned": if include_txs { transactions.as_array().map_or(0, Vec::len) } else { 0 },
        "transactions_truncated": truncated,
        "transactions": transactions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::TcpListener;
    use xrpl_codec::ser::serialize;
    use xrpl_codec::sign::multisign_transaction;
    use xrpl_codec::{STArray, STObject};
    use xrpl_crypto::{AccountId, KeyType, Seed};

    #[test]
    fn lakehouse_ledger_never_claims_validated_without_proof() {
        let out = format_lakehouse_ledger_response(
            "https://mesh.lukejudges.com/archive/ledger/32570",
            32_570,
            true,
            50,
            json!({
                "result": {
                    "ledger_index": 32_570,
                    "validated": true,
                    "transactions": []
                }
            }),
        );
        assert_eq!(out["validated"], false);
        assert_eq!(out["verified_by_proof"], false);
    }

    #[test]
    fn ssrf_ipv6_blocks_nat64_ipv4_compat_6to4_and_teredo() {
        let blocked = [
            "64:ff9b::1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "::127.0.0.1",
            "::8.8.8.8",
            "::1",
            "::",
            "2002::1",
            "2002:7f00:0001::1",
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001:db8::1",
            "fe80::1",
            "fc00::1",
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_disallowed_ssrf_ip(ip), "expected SSRF block for {s}");
        }

        let allowed = ["2606:4700::1", "2001:4860:4860::8888"];
        for s in allowed {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_disallowed_ssrf_ip(ip), "unexpected SSRF block for {s}");
        }
    }

    #[test]
    fn https_reader_rejects_oversized_body_instead_of_truncating_and_enforces_deadline() {
        // 1. Oversized response that happens to start with valid JSON must error, not truncate.
        let body = r#"{"ok":true}          "#;
        let raw_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        struct MockStream {
            read_pos: usize,
            data: Vec<u8>,
            written: Vec<u8>,
        }
        impl Read for MockStream {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.read_pos >= self.data.len() {
                    return Ok(0);
                }
                let n = buf.len().min(self.data.len() - self.read_pos);
                buf[..n].copy_from_slice(&self.data[self.read_pos..self.read_pos + n]);
                self.read_pos += n;
                Ok(n)
            }
        }
        impl Write for MockStream {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.written.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let max_bytes = raw_resp.len() - 1;
        let mut s = MockStream {
            read_pos: 0,
            data: raw_resp.into_bytes(),
            written: Vec::new(),
        };
        let err = read_and_parse_https_json(
            &mut s,
            "example.com",
            443,
            "/",
            Instant::now() + Duration::from_secs(2),
            Duration::from_secs(2),
            max_bytes,
            |_, _| {},
        )
        .unwrap_err();
        assert!(err.contains("exceeded max size"), "got: {err}");

        // 2. Slow-loris server sending 1 byte per 25ms hits overall 60ms wall-clock deadline.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_handle = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut tmp = [0u8; 512];
            let _ = conn.read(&mut tmp);
            let payload = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":1}";
            for b in payload.chunks(1) {
                if conn.write_all(b).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        });

        let mut client = TcpStream::connect(addr).unwrap();
        let timeout = Duration::from_millis(60);
        let err = read_and_parse_https_json(
            &mut client,
            "example.com",
            443,
            "/",
            Instant::now() + timeout,
            timeout,
            4096,
            |stream, rem| {
                let _ = stream.set_read_timeout(Some(rem));
            },
        )
        .unwrap_err();
        assert!(
            err.contains("deadline") || err.contains("timed out"),
            "got: {err}"
        );
        let _ = srv_handle.join();
        let _ = Cursor::new(Vec::<u8>::new());
    }

    #[test]
    fn https_semaphore_caps_concurrency_at_16() {
        let sem = https_fetch_semaphore();
        assert_eq!(sem.available_permits(), MAX_CONCURRENT_HTTPS_FETCHES);
        let mut permits = Vec::new();
        for _ in 0..MAX_CONCURRENT_HTTPS_FETCHES {
            permits.push(sem.try_acquire().unwrap());
        }
        assert!(sem.try_acquire().is_err());
        drop(permits);
        assert_eq!(sem.available_permits(), MAX_CONCURRENT_HTTPS_FETCHES);
    }

    #[tokio::test]
    async fn submit_preflight_cryptographically_verifies_multisig_signers() {
        let owner_seed = Seed::from_passphrase("ms-owner");
        let owner_sk = owner_seed.derive_secret_key(KeyType::Ed25519).unwrap();
        let owner_pk = owner_sk.derive_public_key(KeyType::Ed25519).unwrap();
        let owner = owner_pk.account_id();

        let s1_seed = Seed::from_passphrase("ms-signer-1");
        let s1_sk = s1_seed.derive_secret_key(KeyType::Ed25519).unwrap();
        let s1_pk = s1_sk.derive_public_key(KeyType::Ed25519).unwrap();
        let s1_acct = s1_pk.account_id();

        let s2_seed = Seed::from_passphrase("ms-signer-2");
        let s2_sk = s2_seed.derive_secret_key(KeyType::Secp256k1).unwrap();
        let s2_pk = s2_sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let s2_acct = s2_pk.account_id();

        let dest = Seed::from_passphrase("ms-dest")
            .derive_secret_key(KeyType::Ed25519)
            .unwrap()
            .derive_public_key(KeyType::Ed25519)
            .unwrap()
            .account_id();

        let mut base_tx = STObject::new();
        base_tx
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        base_tx.set_account(sf::ACCOUNT, owner).unwrap();
        base_tx.set_account(sf::DESTINATION, dest).unwrap();
        base_tx
            .set_amount(sf::AMOUNT, STAmount::xrp(10_000_000).unwrap())
            .unwrap();
        base_tx
            .set_amount(sf::FEE, STAmount::xrp(36).unwrap())
            .unwrap();
        base_tx.set_u32(sf::SEQUENCE, 1).unwrap();
        base_tx.set_vl(sf::SIGNING_PUB_KEY, Vec::new()).unwrap();

        let sig1 = multisign_transaction(&base_tx, &s1_acct, &s1_pk, &s1_sk).unwrap();
        let sig2 = multisign_transaction(&base_tx, &s2_acct, &s2_pk, &s2_sk).unwrap();

        let mk_signer = |acct: AccountId, pk: &PublicKey, sig: &[u8]| {
            let mut obj = STObject::new();
            obj.set_account(sf::ACCOUNT, acct).unwrap();
            obj.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
                .unwrap();
            obj.set_vl(sf::TXN_SIGNATURE, sig.to_vec()).unwrap();
            obj
        };

        // 1. Valid 2-of-2 multisig (Ed25519 + secp256k1) in canonical ascending AccountId order passes
        let mut ordered = vec![
            (s1_acct, s1_pk.clone(), sig1.as_bytes().to_vec()),
            (s2_acct, s2_pk.clone(), sig2.as_bytes().to_vec()),
        ];
        ordered.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

        let mut valid_tx = base_tx.clone();
        let mut arr = STArray::new();
        for (acct, pk, sig) in &ordered {
            arr.push(sf::SIGNER, mk_signer(*acct, pk, sig)).unwrap();
        }
        valid_tx.set_array(sf::SIGNERS, arr).unwrap();
        let valid_blob = hex::encode_upper(serialize(&valid_tx).unwrap());
        let res_ok = tool_submit_preflight(None, &json!({ "tx_blob": valid_blob }))
            .await
            .unwrap();
        assert_eq!(res_ok["valid"], true, "{res_ok}");
        assert_eq!(res_ok["engine_result"], "tesSUCCESS");
        assert_eq!(res_ok["checks"]["signature_mode"], "multi_sig");
        assert_eq!(res_ok["checks"]["signature_valid"], true);

        // 1b. Reverse-sorted Signers array is rejected
        let mut rev_tx = base_tx.clone();
        let mut rev_arr = STArray::new();
        for (acct, pk, sig) in ordered.iter().rev() {
            rev_arr.push(sf::SIGNER, mk_signer(*acct, pk, sig)).unwrap();
        }
        rev_tx.set_array(sf::SIGNERS, rev_arr).unwrap();
        let rev_blob = hex::encode_upper(serialize(&rev_tx).unwrap());
        let res_rev = tool_submit_preflight(None, &json!({ "tx_blob": rev_blob }))
            .await
            .unwrap();
        assert_eq!(res_rev["valid"], false, "{res_rev}");
        assert_eq!(res_rev["engine_result"], "temBAD_SIGNATURE");

        // 1c. Self-signing Account inside Signers is rejected
        let self_sig = multisign_transaction(&base_tx, &owner, &owner_pk, &owner_sk).unwrap();
        let mut self_tx = base_tx.clone();
        let mut self_arr = STArray::new();
        self_arr
            .push(sf::SIGNER, mk_signer(owner, &owner_pk, self_sig.as_bytes()))
            .unwrap();
        self_tx.set_array(sf::SIGNERS, self_arr).unwrap();
        let self_blob = hex::encode_upper(serialize(&self_tx).unwrap());
        let res_self = tool_submit_preflight(None, &json!({ "tx_blob": self_blob }))
            .await
            .unwrap();
        assert_eq!(res_self["valid"], false, "{res_self}");
        assert_eq!(res_self["engine_result"], "temBAD_SIGNATURE");

        // 1d. 2-signer multi-sig paying only 1 * open_ledger_fee (10 drops < 30 drops) is rejected as telINSUF_FEE_P
        let mut low_fee_tx = base_tx.clone();
        low_fee_tx
            .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
            .unwrap();
        let lf_sig1 = multisign_transaction(&low_fee_tx, &s1_acct, &s1_pk, &s1_sk).unwrap();
        let lf_sig2 = multisign_transaction(&low_fee_tx, &s2_acct, &s2_pk, &s2_sk).unwrap();
        let mut lf_ordered = vec![
            (s1_acct, s1_pk.clone(), lf_sig1.as_bytes().to_vec()),
            (s2_acct, s2_pk.clone(), lf_sig2.as_bytes().to_vec()),
        ];
        lf_ordered.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let mut lf_arr = STArray::new();
        for (acct, pk, sig) in &lf_ordered {
            lf_arr.push(sf::SIGNER, mk_signer(*acct, pk, sig)).unwrap();
        }
        low_fee_tx.set_array(sf::SIGNERS, lf_arr).unwrap();
        let low_fee_blob = hex::encode_upper(serialize(&low_fee_tx).unwrap());
        let res_low_fee = tool_submit_preflight(None, &json!({ "tx_blob": low_fee_blob }))
            .await
            .unwrap();
        assert_eq!(res_low_fee["valid"], false, "{res_low_fee}");
        assert_eq!(res_low_fee["engine_result"], "telINSUF_FEE_P");

        // 2. Forged/bogus signature inside Signers is rejected
        let mut forged_tx = base_tx.clone();
        let mut forged_arr = STArray::new();
        forged_arr
            .push(sf::SIGNER, mk_signer(s1_acct, &s1_pk, &[0xAA; 64]))
            .unwrap();
        forged_tx.set_array(sf::SIGNERS, forged_arr).unwrap();
        let forged_blob = hex::encode_upper(serialize(&forged_tx).unwrap());
        let res_forged = tool_submit_preflight(None, &json!({ "tx_blob": forged_blob }))
            .await
            .unwrap();
        assert_eq!(res_forged["valid"], false, "{res_forged}");
        assert_eq!(res_forged["engine_result"], "temBAD_SIGNATURE");
        assert_eq!(res_forged["checks"]["signature_valid"], false);

        // 3. Duplicate signer account (even with valid signatures) is rejected
        let mut dup_tx = base_tx.clone();
        let mut dup_arr = STArray::new();
        dup_arr
            .push(sf::SIGNER, mk_signer(s1_acct, &s1_pk, sig1.as_bytes()))
            .unwrap();
        dup_arr
            .push(sf::SIGNER, mk_signer(s1_acct, &s1_pk, sig1.as_bytes()))
            .unwrap();
        dup_tx.set_array(sf::SIGNERS, dup_arr).unwrap();
        let dup_blob = hex::encode_upper(serialize(&dup_tx).unwrap());
        let res_dup = tool_submit_preflight(None, &json!({ "tx_blob": dup_blob }))
            .await
            .unwrap();
        assert_eq!(res_dup["valid"], false, "{res_dup}");
        assert_eq!(res_dup["checks"]["signature_valid"], false);

        // 4. Empty Signers array is rejected
        let mut empty_tx = base_tx;
        empty_tx.set_array(sf::SIGNERS, STArray::new()).unwrap();
        let empty_blob = hex::encode_upper(serialize(&empty_tx).unwrap());
        let res_empty = tool_submit_preflight(None, &json!({ "tx_blob": empty_blob }))
            .await
            .unwrap();
        assert_eq!(res_empty["valid"], false, "{res_empty}");
        assert_eq!(res_empty["checks"]["signature_valid"], false);
    }

    #[tokio::test]
    async fn submit_preflight_rejects_expired_last_ledger_sequence_equal_to_closed_seq() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use xrpl_codec::sign::sign_transaction;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..6 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("\"fee\"") {
                        r#"{"result":{"status":"success","drops":{"open_ledger_fee":"12"}}}"#
                    } else if req.contains("\"ledger_closed\"") {
                        r#"{"result":{"status":"success","ledger_index":1000}}"#
                    } else {
                        r#"{"result":{"status":"success","account_data":{"Sequence":1,"Balance":"100000000"}}}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let rpc = RpcClient::new(&format!("http://{addr}")).unwrap();
        let seed = Seed::from_passphrase("lls-owner");
        let sk = seed.derive_secret_key(KeyType::Ed25519).unwrap();
        let pk = sk.derive_public_key(KeyType::Ed25519).unwrap();
        let owner = pk.account_id();
        let dest = Seed::from_passphrase("lls-dest")
            .derive_secret_key(KeyType::Ed25519)
            .unwrap()
            .derive_public_key(KeyType::Ed25519)
            .unwrap()
            .account_id();

        let make_signed = |lls: u32| {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
                .unwrap();
            tx.set_account(sf::ACCOUNT, owner).unwrap();
            tx.set_account(sf::DESTINATION, dest).unwrap();
            tx.set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
                .unwrap();
            tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
            tx.set_u32(sf::SEQUENCE, 1).unwrap();
            tx.set_u32(sf::LAST_LEDGER_SEQUENCE, lls).unwrap();
            sign_transaction(&mut tx, &pk, &sk).unwrap();
            hex::encode_upper(serialize(&tx).unwrap())
        };

        // LastLedgerSequence == ledger_closed (1000) must be rejected as tefMAX_LEDGER.
        let res_expired =
            tool_submit_preflight(Some(&rpc), &json!({ "tx_blob": make_signed(1000) }))
                .await
                .unwrap();
        assert_eq!(res_expired["valid"], false, "{res_expired}");
        assert_eq!(res_expired["engine_result"], "tefMAX_LEDGER");

        // LastLedgerSequence == ledger_closed + 1 (1001) must succeed.
        let res_ok = tool_submit_preflight(Some(&rpc), &json!({ "tx_blob": make_signed(1001) }))
            .await
            .unwrap();
        assert_eq!(res_ok["valid"], true, "{res_ok}");
        assert_eq!(res_ok["engine_result"], "tesSUCCESS");
    }

    #[tokio::test]
    async fn submit_preflight_rejects_act_not_found_and_non_ticket_sequence_zero() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use xrpl_codec::sign::sign_transaction;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..6 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("\"fee\"") {
                        r#"{"result":{"status":"success","drops":{"open_ledger_fee":"12"}}}"#
                    } else if req.contains("\"ledger_closed\"") {
                        r#"{"result":{"status":"success","ledger_index":1000}}"#
                    } else {
                        r#"{"result":{"status":"error","error":"actNotFound","error_message":"Account not found."}}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let rpc = RpcClient::new(&format!("http://{addr}")).unwrap();
        let seed = Seed::from_passphrase("preflight-act-not-found");
        let sk = seed.derive_secret_key(KeyType::Ed25519).unwrap();
        let pk = sk.derive_public_key(KeyType::Ed25519).unwrap();
        let owner = pk.account_id();
        let dest = Seed::from_passphrase("preflight-dest")
            .derive_secret_key(KeyType::Ed25519)
            .unwrap()
            .derive_public_key(KeyType::Ed25519)
            .unwrap()
            .account_id();

        let make_signed = |seq: u32, ticket: Option<u32>| {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
                .unwrap();
            tx.set_account(sf::ACCOUNT, owner).unwrap();
            tx.set_account(sf::DESTINATION, dest).unwrap();
            tx.set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
                .unwrap();
            tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
            tx.set_u32(sf::SEQUENCE, seq).unwrap();
            if let Some(t) = ticket {
                tx.set_u32(sf::TICKET_SEQUENCE, t).unwrap();
            }
            sign_transaction(&mut tx, &pk, &sk).unwrap();
            hex::encode_upper(serialize(&tx).unwrap())
        };

        // 1. account_info returning actNotFound must fail with terNO_ACCOUNT (-96).
        let res_no_acct =
            tool_submit_preflight(Some(&rpc), &json!({ "tx_blob": make_signed(1, None) }))
                .await
                .unwrap();
        assert_eq!(res_no_acct["valid"], false, "{res_no_acct}");
        assert_eq!(res_no_acct["engine_result"], "terNO_ACCOUNT");
        assert_eq!(res_no_acct["engine_result_code"], -96);

        // 2. Sequence == 0 without TicketSequence must fail (even offline without RPC).
        let res_seq0 = tool_submit_preflight(None, &json!({ "tx_blob": make_signed(0, None) }))
            .await
            .unwrap();
        assert_eq!(res_seq0["valid"], false, "{res_seq0}");
        assert_eq!(res_seq0["engine_result"], "tefPAST_SEQ");

        // 3. Sequence == 0 WITH TicketSequence still passes offline preflight.
        let res_ticket =
            tool_submit_preflight(None, &json!({ "tx_blob": make_signed(0, Some(7)) }))
                .await
                .unwrap();
        assert_eq!(res_ticket["valid"], true, "{res_ticket}");
        assert_eq!(res_ticket["engine_result"], "tesSUCCESS");
    }

    #[tokio::test]
    async fn submit_preflight_fails_closed_on_http_503_and_missing_account_data() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use xrpl_codec::sign::sign_transaction;

        let seed = Seed::from_passphrase("preflight-503-owner");
        let sk = seed.derive_secret_key(KeyType::Ed25519).unwrap();
        let pk = sk.derive_public_key(KeyType::Ed25519).unwrap();
        let owner = pk.account_id();
        let dest = Seed::from_passphrase("preflight-503-dest")
            .derive_secret_key(KeyType::Ed25519)
            .unwrap()
            .derive_public_key(KeyType::Ed25519)
            .unwrap()
            .account_id();

        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, owner).unwrap();
        tx.set_account(sf::DESTINATION, dest).unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        sign_transaction(&mut tx, &pk, &sk).unwrap();
        let blob = hex::encode_upper(serialize(&tx).unwrap());

        // Case 1: mock HTTP 503 server returning JSON error body.
        let listener_503 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_503 = listener_503.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener_503.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let body = r#"{"message":"overloaded"}"#;
                    let resp = format!(
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let rpc_503 = RpcClient::new(&format!("http://{addr_503}")).unwrap();
        let res_503 = tool_submit_preflight(Some(&rpc_503), &json!({ "tx_blob": blob }))
            .await
            .unwrap();
        assert_eq!(res_503["valid"], false, "{res_503}");
        assert_eq!(res_503["engine_result"], "terRETRY");

        // Case 2: HTTP 200 account_info response missing account_data must also fail closed.
        let listener_empty = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_empty = listener_empty.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener_empty.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("\"fee\"") {
                        r#"{"result":{"status":"success","drops":{"open_ledger_fee":"12"}}}"#
                    } else if req.contains("\"ledger_closed\"") {
                        r#"{"result":{"status":"success","ledger_index":1000}}"#
                    } else {
                        r#"{"result":{"status":"success"}}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let rpc_empty = RpcClient::new(&format!("http://{addr_empty}")).unwrap();
        let res_empty = tool_submit_preflight(Some(&rpc_empty), &json!({ "tx_blob": blob }))
            .await
            .unwrap();
        assert_eq!(res_empty["valid"], false, "{res_empty}");
        assert_eq!(res_empty["engine_result"], "terRETRY");
    }

    #[test]
    fn join_guide_rejects_shell_injection_inputs() {
        assert!(tool_mesh_join_guide(&json!({
            "platform": "vps",
            "region": "eu-central",
            "domain": "relay.example.com",
            "label": "My Relay_1.0-eu"
        }))
        .is_ok());

        for bad_region in [
            "eu;rm -rf /",
            "$(id)",
            "EU",
            "-bad",
            "a".repeat(33).as_str(),
        ] {
            if bad_region == "-bad" {
                continue;
            }
            assert!(
                tool_mesh_join_guide(&json!({ "region": bad_region })).is_err(),
                "expected bad region {bad_region:?} to be rejected"
            );
        }
        for bad_domain in [
            "-leading.com",
            "a.com;id",
            "a.com|sh",
            "a.com\nid",
            "a`id`.com",
        ] {
            assert!(
                tool_mesh_join_guide(&json!({ "domain": bad_domain })).is_err(),
                "expected bad domain {bad_domain:?} to be rejected"
            );
        }
        for bad_label in [
            "ok$(id)", "a`b`", "a;b", "a|b", "a&b", "a'b", "a\"b", "a\\b", "a\nb",
        ] {
            assert!(
                tool_mesh_join_guide(&json!({ "label": bad_label })).is_err(),
                "expected bad label {bad_label:?} to be rejected"
            );
        }
    }

    #[test]
    fn ssrf_validator_blocks_nat64_local_use_single_label_and_localdomain() {
        for bad in [
            "https://[64:ff9b:1::127.0.0.1]/health",
            "https://[64:ff9b::169.254.169.254]/latest",
            "https://[::ffff:127.0.0.1]/health",
            "https://[2001::1]/health",
            "https://[2002:7f00:0001::1]/health",
            "https://ip6-localhost/health",
            "https://service.localdomain/health",
            "https://metadata/computeMetadata/v1/",
            "https://redis:6379/",
            "https://-bad.example.com/",
        ] {
            assert!(
                parse_and_validate_https_url(bad).is_err(),
                "expected SSRF URL {bad} to be rejected"
            );
        }
        assert!(parse_and_validate_https_url("https://light.lukejudges.com/health").is_ok());
    }
}
