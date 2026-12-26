//! Zero-dependency HTTP/1.1 JSON-RPC client for talking to a Challenger or `xrpld` node.

use std::time::Duration;

use serde_json::{json, Value};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const RPC_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_INFLIGHT_DNS_THREADS: usize = 16;
static INFLIGHT_DNS_THREADS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Errors returned by the JSON-RPC client.
#[derive(Debug, Error)]
pub enum RpcClientError {
    /// Endpoint URL could not be parsed.
    #[error("invalid RPC URL `{0}`: expected http://host:port[/path]")]
    InvalidUrl(String),
    /// Network or I/O failure.
    #[error("RPC I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Request timed out.
    #[error("RPC request timed out")]
    Timeout,
    /// Invalid HTTP or JSON response.
    #[error("invalid RPC response: {0}")]
    Protocol(String),
    /// Node returned an XRPL RPC error object.
    #[error("XRPL RPC error `{code}`: {message}")]
    Rpc {
        /// XRPL error identifier (e.g. `actNotFound`).
        code: String,
        /// Human-readable message.
        message: String,
    },
}

/// Lightweight HTTP/1.1 JSON-RPC client targeting a Challenger or `xrpld` endpoint.
#[derive(Debug, Clone)]
pub struct RpcClient {
    host: String,
    port: u16,
    path: String,
    url: String,
}

impl RpcClient {
    /// Parses an `http://host[:port][/path]` URL into an [`RpcClient`].
    pub fn new(url: &str) -> Result<Self, RpcClientError> {
        let trimmed = url.trim();
        if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(RpcClientError::InvalidUrl(trimmed.to_owned()));
        }
        let rest = trimmed
            .strip_prefix("http://")
            .ok_or_else(|| RpcClientError::InvalidUrl(trimmed.to_owned()))?;
        let (host_port, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
            None => (rest, "/".to_owned()),
        };
        let (host, port) = if let Some(rest_v6) = host_port.strip_prefix('[') {
            let (v6_host, after_bracket) = rest_v6
                .split_once(']')
                .ok_or_else(|| RpcClientError::InvalidUrl(trimmed.to_owned()))?;
            if v6_host.is_empty() {
                return Err(RpcClientError::InvalidUrl(trimmed.to_owned()));
            }
            let port = if after_bracket.is_empty() {
                80
            } else if let Some(p) = after_bracket.strip_prefix(':') {
                p.parse::<u16>()
                    .map_err(|_| RpcClientError::InvalidUrl(trimmed.to_owned()))?
            } else {
                return Err(RpcClientError::InvalidUrl(trimmed.to_owned()));
            };
            (v6_host.to_owned(), port)
        } else {
            match host_port.rsplit_once(':') {
                Some((h, p)) => {
                    let port = p
                        .parse::<u16>()
                        .map_err(|_| RpcClientError::InvalidUrl(trimmed.to_owned()))?;
                    (h.to_owned(), port)
                }
                None => (host_port.to_owned(), 80),
            }
        };
        if host.is_empty() {
            return Err(RpcClientError::InvalidUrl(trimmed.to_owned()));
        }
        Ok(Self {
            host,
            port,
            path,
            url: trimmed.to_owned(),
        })
    }

    /// Returns the HTTP `Host` header value, bracketing IPv6 literals per RFC 3986.
    fn host_header(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Returns the configured RPC URL string.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Executes an XRPL JSON-RPC method asynchronously and returns the `result` object.
    pub async fn call(&self, method: &str, params: Value) -> Result<Value, RpcClientError> {
        let payload = json!({
            "method": method,
            "params": [params],
        });
        let body = serde_json::to_vec(&payload)
            .map_err(|e| RpcClientError::Protocol(format!("serialize request: {e}")))?;

        let raw = tokio::time::timeout(RPC_TIMEOUT, self.send_http(&body))
            .await
            .map_err(|_| RpcClientError::Timeout)??;
        parse_rpc_response(&raw)
    }

    /// Synchronous variant used inside [`xrpl_tx_engine::StateBacking`] lazy lookups.
    pub fn call_blocking(&self, method: &str, params: Value) -> Result<Value, RpcClientError> {
        self.call_blocking_with_timeout(method, params, RPC_TIMEOUT)
    }

    fn call_blocking_with_timeout(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, RpcClientError> {
        use std::io::{ErrorKind, Read as _, Write as _};
        use std::time::Instant;

        let deadline = Instant::now() + timeout;
        let payload = json!({
            "method": method,
            "params": [params],
        });
        let body = serde_json::to_vec(&payload)
            .map_err(|e| RpcClientError::Protocol(format!("serialize request: {e}")))?;
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.path,
            self.host_header(),
            body.len()
        );

        let addrs = resolve_addrs_with_deadline(&self.host, self.port, deadline)?;
        if addrs.is_empty() {
            return Err(RpcClientError::Io(std::io::Error::new(
                ErrorKind::AddrNotAvailable,
                format!(
                    "no socket addresses resolved for {}:{}",
                    self.host, self.port
                ),
            )));
        }
        let mut stream_opt = None;
        let mut last_err: Option<std::io::Error> = None;
        for addr in addrs {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(RpcClientError::Timeout);
            }
            match std::net::TcpStream::connect_timeout(&addr, rem) {
                Ok(s) => {
                    stream_opt = Some(s);
                    break;
                }
                Err(e) => {
                    if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
                        && Instant::now() >= deadline
                    {
                        return Err(RpcClientError::Timeout);
                    }
                    last_err = Some(e);
                }
            }
        }
        let mut stream = match stream_opt {
            Some(s) => s,
            None => {
                let err = last_err.unwrap_or_else(|| {
                    std::io::Error::new(ErrorKind::NotConnected, "failed to connect")
                });
                if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
                    return Err(RpcClientError::Timeout);
                }
                return Err(RpcClientError::Io(err));
            }
        };

        write_all_with_deadline(&mut stream, req.as_bytes(), deadline)?;
        write_all_with_deadline(&mut stream, &body, deadline)?;
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(RpcClientError::Timeout);
        }
        stream.set_write_timeout(Some(rem))?;
        stream.flush().map_err(|e| {
            if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
                RpcClientError::Timeout
            } else {
                RpcClientError::Io(e)
            }
        })?;

        let mut raw = Vec::with_capacity(4096);
        let mut buf = [0u8; 8192];
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(RpcClientError::Timeout);
            }
            stream.set_read_timeout(Some(rem))?;
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len().saturating_add(n) > MAX_RESPONSE_BYTES {
                        return Err(RpcClientError::Protocol("response exceeded 16 MiB".into()));
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                    return Err(RpcClientError::Timeout);
                }
                Err(e) => return Err(RpcClientError::Io(e)),
            }
        }
        parse_rpc_response(&raw)
    }

    async fn send_http(&self, body: &[u8]) -> Result<Vec<u8>, RpcClientError> {
        let mut stream = TcpStream::connect((self.host.as_str(), self.port)).await?;
        let _ = stream.set_nodelay(true);
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.path,
            self.host_header(),
            body.len()
        );
        stream.write_all(req.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.flush().await?;

        let mut raw = Vec::with_capacity(4096);
        let mut buf = [0u8; 8192];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if raw.len().saturating_add(n) > MAX_RESPONSE_BYTES {
                return Err(RpcClientError::Protocol("response exceeded 16 MiB".into()));
            }
            raw.extend_from_slice(&buf[..n]);
        }
        Ok(raw)
    }
}

fn resolve_addrs_with_deadline(
    host: &str,
    port: u16,
    deadline: std::time::Instant,
) -> Result<Vec<std::net::SocketAddr>, RpcClientError> {
    use std::net::{IpAddr, SocketAddr, ToSocketAddrs as _};
    use std::sync::mpsc;

    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let rem = deadline.saturating_duration_since(std::time::Instant::now());
    if rem.is_zero() {
        return Err(RpcClientError::Timeout);
    }
    #[allow(deprecated)] // Keep MSRV 1.89 compatibility (`try_update` is 1.95+).
    if INFLIGHT_DNS_THREADS
        .fetch_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |cur| (cur < MAX_INFLIGHT_DNS_THREADS).then_some(cur + 1),
        )
        .is_err()
    {
        return Err(RpcClientError::Io(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "too many concurrent DNS resolutions in flight",
        )));
    }
    struct DnsThreadGuard;
    impl Drop for DnsThreadGuard {
        fn drop(&mut self) {
            INFLIGHT_DNS_THREADS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
    }
    let guard = DnsThreadGuard;
    let host_owned = host.to_owned();
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("xrpl-mcp-dns".into())
        .spawn(move || {
            let _guard = guard;
            let res = (host_owned.as_str(), port)
                .to_socket_addrs()
                .map(|iter| iter.collect::<Vec<_>>());
            let _ = tx.send(res);
        })
        .map_err(RpcClientError::Io)?;
    match rx.recv_timeout(rem) {
        Ok(Ok(addrs)) => Ok(addrs),
        Ok(Err(e)) => Err(RpcClientError::Io(e)),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(RpcClientError::Timeout),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(RpcClientError::Io(
            std::io::Error::other("DNS resolution thread terminated"),
        )),
    }
}

fn write_all_with_deadline(
    stream: &mut std::net::TcpStream,
    mut data: &[u8],
    deadline: std::time::Instant,
) -> Result<(), RpcClientError> {
    use std::io::{ErrorKind, Write as _};

    while !data.is_empty() {
        let rem = deadline.saturating_duration_since(std::time::Instant::now());
        if rem.is_zero() {
            return Err(RpcClientError::Timeout);
        }
        stream.set_write_timeout(Some(rem))?;
        match stream.write(data) {
            Ok(0) => {
                return Err(RpcClientError::Io(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "failed to write whole request buffer",
                )));
            }
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err(RpcClientError::Timeout);
            }
            Err(e) => return Err(RpcClientError::Io(e)),
        }
    }
    Ok(())
}

fn parse_rpc_response(raw: &[u8]) -> Result<Value, RpcClientError> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| RpcClientError::Protocol("missing HTTP header terminator".into()))?;
    let headers = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| RpcClientError::Protocol("non-UTF8 HTTP headers".into()))?;
    let status_line = headers
        .lines()
        .next()
        .ok_or_else(|| RpcClientError::Protocol("missing HTTP status line".into()))?;
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts
        .next()
        .ok_or_else(|| RpcClientError::Protocol("missing HTTP version".into()))?;
    if !version.starts_with("HTTP/") {
        return Err(RpcClientError::Protocol(format!(
            "invalid HTTP status line: {status_line}"
        )));
    }
    let status_code: u16 = status_parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            RpcClientError::Protocol(format!("invalid HTTP status code: {status_line}"))
        })?;
    if !(200..300).contains(&status_code) {
        return Err(RpcClientError::Protocol(format!(
            "HTTP status {status_code}: {status_line}"
        )));
    }
    let body_slice = &raw[header_end + 4..];

    let is_chunked = headers.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:")
            && l.to_ascii_lowercase().contains("chunked")
    });
    let decoded_body: Vec<u8>;
    let json_bytes = if is_chunked {
        decoded_body = decode_chunked(body_slice)?;
        decoded_body.as_slice()
    } else {
        body_slice
    };

    let parsed: Value = serde_json::from_slice(json_bytes)
        .map_err(|e| RpcClientError::Protocol(format!("invalid JSON body: {e}")))?;
    let top_error = parsed.get("error").filter(|v| !v.is_null()).cloned();
    let result = parsed.get("result").cloned().unwrap_or(parsed);
    let err_val = top_error.or_else(|| result.get("error").filter(|v| !v.is_null()).cloned());
    if let Some(err) = err_val {
        let (code, message) = match &err {
            Value::String(s) => {
                let msg = result
                    .get("error_message")
                    .and_then(Value::as_str)
                    .unwrap_or(s)
                    .to_owned();
                (s.clone(), msg)
            }
            Value::Object(obj) => {
                let code = obj
                    .get("code")
                    .map(|c| {
                        c.as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| c.to_string())
                    })
                    .unwrap_or_else(|| "rpcError".to_owned());
                let msg = obj
                    .get("message")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| err.to_string());
                (code, msg)
            }
            other => {
                let code = other.to_string();
                let msg = result
                    .get("error_message")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| code.clone());
                (code, msg)
            }
        };
        return Err(RpcClientError::Rpc { code, message });
    }
    if result.get("status").and_then(Value::as_str) == Some("error") {
        let message = result
            .get("error_message")
            .and_then(Value::as_str)
            .unwrap_or("RPC returned status=error")
            .to_owned();
        return Err(RpcClientError::Rpc {
            code: "error".to_owned(),
            message,
        });
    }
    Ok(result)
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, RpcClientError> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let len_str = std::str::from_utf8(&data[..pos])
            .map_err(|_| RpcClientError::Protocol("invalid chunk size".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(len_str, 16)
            .map_err(|_| RpcClientError::Protocol("invalid hex chunk size".into()))?;
        data = &data[pos + 2..];
        if chunk_len == 0 {
            break;
        }
        if data.len() < chunk_len {
            return Err(RpcClientError::Protocol("truncated chunked body".into()));
        }
        out.extend_from_slice(&data[..chunk_len]);
        data = &data[chunk_len..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bracketed_ipv6_urls_and_formats_host_header() {
        let c = RpcClient::new("http://[::1]:5005/rpc").unwrap();
        assert_eq!(c.host, "::1");
        assert_eq!(c.port, 5005);
        assert_eq!(c.path, "/rpc");
        assert_eq!(c.host_header(), "[::1]:5005");

        let c_default = RpcClient::new("http://[::1]").unwrap();
        assert_eq!(c_default.host, "::1");
        assert_eq!(c_default.port, 80);
        assert_eq!(c_default.path, "/");
        assert_eq!(c_default.host_header(), "[::1]:80");

        let c_v4 = RpcClient::new("http://127.0.0.1:5005").unwrap();
        assert_eq!(c_v4.host, "127.0.0.1");
        assert_eq!(c_v4.port, 5005);
        assert_eq!(c_v4.host_header(), "127.0.0.1:5005");

        assert!(RpcClient::new("http://[::1").is_err());
        assert!(RpcClient::new("http://[]:5005").is_err());
        assert!(RpcClient::new("http://[::1]:notaport").is_err());
        assert!(RpcClient::new("http://[::1]junk").is_err());
    }

    #[test]
    fn rejects_crlf_and_whitespace_in_url() {
        for bad in [
            "http://127.0.0.1:5005/rpc\r\nX-Injected: 1",
            "http://127.0.0.1:5005/rpc\nGET / HTTP/1.1",
            "http://127.0.0.1:5005/rpc HTTP/1.1",
            "http://127.0.0.1:5005/\tbad",
            "http://127.0.0.1:5005/\x00bad",
            "http://127.0.0.1\r\n:5005/",
        ] {
            assert!(
                matches!(RpcClient::new(bad), Err(RpcClientError::InvalidUrl(_))),
                "expected InvalidUrl for {bad:?}"
            );
        }
    }

    #[test]
    fn call_blocking_enforces_wall_clock_deadline_against_slow_drip_server() {
        use std::io::Write as _;
        use std::net::TcpListener;
        use std::time::Instant;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let payload = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"result\":{\"status\":\"success\"}}";
                for &b in payload {
                    if stream.write_all(&[b]).is_err() {
                        break;
                    }
                    let _ = stream.flush();
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        });

        let client = RpcClient::new(&format!("http://{addr}/")).unwrap();
        let start = Instant::now();
        let err = client
            .call_blocking_with_timeout("server_info", json!({}), Duration::from_millis(160))
            .unwrap_err();
        let elapsed = start.elapsed();
        assert!(
            matches!(err, RpcClientError::Timeout),
            "expected RpcClientError::Timeout, got: {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "deadline was not enforced promptly: {elapsed:?}"
        );
        let _ = server.join();
    }

    #[test]
    fn write_all_with_deadline_times_out_when_peer_stalls_reads() {
        use std::net::{TcpListener, TcpStream};
        use std::sync::mpsc;
        use std::time::Instant;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let _accepted = listener.accept().ok();
            // Hold socket open without reading so the client's TCP send buffer fills.
            let _ = done_rx.recv_timeout(Duration::from_secs(5));
        });

        let mut client = TcpStream::connect(addr).unwrap();
        let big_payload = vec![0x42u8; 32 * 1024 * 1024];
        let start = Instant::now();
        let err = write_all_with_deadline(
            &mut client,
            &big_payload,
            Instant::now() + Duration::from_millis(120),
        )
        .unwrap_err();
        let elapsed = start.elapsed();

        let _ = done_tx.send(());
        let _ = server.join();

        assert!(
            matches!(err, RpcClientError::Timeout),
            "expected RpcClientError::Timeout on stalled write, got: {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "write deadline was not enforced promptly: {elapsed:?}"
        );
    }

    #[test]
    fn resolve_addrs_with_deadline_fails_cleanly_when_dns_threads_saturated() {
        use std::sync::atomic::Ordering;
        use std::time::Instant;

        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                INFLIGHT_DNS_THREADS.fetch_sub(MAX_INFLIGHT_DNS_THREADS, Ordering::AcqRel);
            }
        }
        INFLIGHT_DNS_THREADS.fetch_add(MAX_INFLIGHT_DNS_THREADS, Ordering::AcqRel);
        let _restore = Restore;

        let err = resolve_addrs_with_deadline(
            "example.invalid",
            5005,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(
            matches!(err, RpcClientError::Io(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "expected WouldBlock Io error when DNS threads saturated, got: {err:?}"
        );
        // IP literals bypass the thread pool and still succeed.
        let addrs =
            resolve_addrs_with_deadline("127.0.0.1", 5005, Instant::now() + Duration::from_secs(1))
                .unwrap();
        assert_eq!(addrs.len(), 1);
    }

    #[test]
    fn parse_rpc_response_rejects_non_2xx_and_jsonrpc_object_errors() {
        let http_503 = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n\r\n{\"message\":\"overloaded\"}";
        let err = parse_rpc_response(http_503).unwrap_err();
        assert!(
            matches!(err, RpcClientError::Protocol(ref m) if m.contains("503")),
            "expected Protocol error for HTTP 503, got: {err:?}"
        );

        let jsonrpc_obj_err = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"error\":{\"code\":-32000,\"message\":\"internal\"}}";
        let err = parse_rpc_response(jsonrpc_obj_err).unwrap_err();
        assert!(
            matches!(err, RpcClientError::Rpc { ref code, ref message } if code == "-32000" && message == "internal"),
            "expected Rpc error for JSON-RPC 2.0 error object, got: {err:?}"
        );

        let status_error = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"result\":{\"status\":\"error\",\"error_message\":\"node busy\"}}";
        let err = parse_rpc_response(status_error).unwrap_err();
        assert!(
            matches!(err, RpcClientError::Rpc { ref code, ref message } if code == "error" && message == "node busy"),
            "expected Rpc error for status=error payload, got: {err:?}"
        );

        let ok_resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"result\":{\"status\":\"success\",\"ledger_index\":42}}";
        let val = parse_rpc_response(ok_resp).unwrap();
        assert_eq!(val["ledger_index"], 42);
    }
}
