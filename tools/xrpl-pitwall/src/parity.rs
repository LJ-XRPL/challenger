//! Native async XRPL WebSocket RPC differential parity harness.
//!
//! Compares a target XRPL WebSocket endpoint (default: `wss://mesh.lukejudges.com/`)
//! against a reference endpoint (default: `wss://s2.ripple.com/`) across 24 real-world
//! XRPL RPC test cases using only existing workspace dependencies (`tokio`, `openssl`,
//! `tokio-openssl`, `serde`, `serde_json`).

use std::collections::HashSet;
use std::fmt;
use std::pin::Pin;
use std::time::{Duration, Instant};

use openssl::rand::rand_bytes;
use openssl::sha::sha256;
use openssl::ssl::{SslConnector, SslMethod};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_openssl::SslStream;

use crate::error::PitwallError;

/// Default target XRPL WebSocket endpoint.
pub const DEFAULT_TARGET: &str = "wss://mesh.lukejudges.com/";
/// Default reference XRPL WebSocket endpoint.
pub const DEFAULT_REF: &str = "wss://s2.ripple.com/";

const AMM_ACCOUNT: &str = "rGRUZfeqTrwizmiT4fZdVYgEWdoac2WBQ";
const CLASSIC_ACCOUNT: &str = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";
const BITSTAMP_ISSUER: &str = "rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B";
const HIST_LEDGER: u64 = 108_880_000;
const HIST_LEDGER_MIN: u64 = 108_870_000;

const XRPL_B58_ALPHABET: &[u8; 58] = b"rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";

/// Configuration options for running the WebSocket RPC parity suite.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParityOptions {
    /// Target XRPL WebSocket URL (`ws://` or `wss://`).
    pub target: String,
    /// Reference XRPL WebSocket URL (`ws://` or `wss://`).
    pub reference: String,
    /// Per-RPC timeout in seconds.
    pub timeout_secs: u64,
    /// Optional substring filter to run only matching test names.
    pub filter: Option<String>,
    /// Emit machine-readable JSON instead of an aligned text table.
    pub json_out: bool,
}

impl Default for ParityOptions {
    fn default() -> Self {
        Self {
            target: DEFAULT_TARGET.to_string(),
            reference: DEFAULT_REF.to_string(),
            timeout_secs: 20,
            filter: None,
            json_out: false,
        }
    }
}

/// Outcome status for a single parity test case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ParityStatus {
    /// Target matched reference within tolerance.
    Pass,
    /// Target succeeded but differed in a non-fatal way (e.g. tip skew or ref error).
    Warn,
    /// Target failed transport, returned an error, or violated a parity assertion.
    Fail,
}

impl fmt::Display for ParityStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pass => f.write_str("PASS"),
            Self::Warn => f.write_str("WARN"),
            Self::Fail => f.write_str("FAIL"),
        }
    }
}

/// Result row for a single parity test case.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParityRow {
    /// Name of the test case.
    pub name: String,
    /// Target round-trip latency in milliseconds.
    pub target_ms: f64,
    /// Target response payload size in bytes.
    pub target_bytes: usize,
    /// Reference round-trip latency in milliseconds.
    pub ref_ms: f64,
    /// Reference response payload size in bytes.
    pub ref_bytes: usize,
    /// Parity outcome (`PASS`, `WARN`, or `FAIL`).
    pub status: ParityStatus,
    /// Human-readable summary notes for the test result.
    pub notes: String,
    /// Transport error on target, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_err: Option<String>,
    /// Transport error on reference, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ref_err: Option<String>,
}

/// Aggregate summary of a full or filtered parity run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParitySummary {
    /// Count of passing tests.
    pub pass: usize,
    /// Count of warning tests.
    pub warn: usize,
    /// Count of failing tests.
    pub fail: usize,
    /// Per-test outcome rows in execution order.
    pub rows: Vec<ParityRow>,
}

impl ParitySummary {
    /// Builds a [`ParitySummary`] from an ordered list of [`ParityRow`]s.
    pub fn from_rows(rows: Vec<ParityRow>) -> Self {
        let mut pass = 0;
        let mut warn = 0;
        let mut fail = 0;
        for row in &rows {
            match row.status {
                ParityStatus::Pass => pass += 1,
                ParityStatus::Warn => warn += 1,
                ParityStatus::Fail => fail += 1,
            }
        }
        Self {
            pass,
            warn,
            fail,
            rows,
        }
    }

    /// Renders the parity results as an aligned ASCII table with summary footer.
    pub fn render_table(&self, target_url: &str, ref_url: &str) -> String {
        let mut out = String::new();
        out.push_str(&format!("Target : {target_url}\n"));
        out.push_str(&format!("Ref    : {ref_url}\n\n"));

        let headers = [
            "TEST_NAME",
            "TARGET (ms, bytes)",
            "REF (ms, bytes)",
            "PARITY",
            "NOTES",
        ];

        let formatted: Vec<[String; 5]> = self
            .rows
            .iter()
            .map(|r| {
                [
                    r.name.clone(),
                    fmt_metrics(r.target_ms, r.target_bytes, r.target_err.as_deref()),
                    fmt_metrics(r.ref_ms, r.ref_bytes, r.ref_err.as_deref()),
                    r.status.to_string(),
                    r.notes.clone(),
                ]
            })
            .collect();

        let mut widths = [0usize; 5];
        for i in 0..5 {
            widths[i] = headers[i].len();
            for row in &formatted {
                widths[i] = widths[i].max(row[i].len());
            }
        }

        let header_line = format!(
            "{:<w0$} | {:>w1$} | {:>w2$} | {:<w3$} | {}",
            headers[0],
            headers[1],
            headers[2],
            headers[3],
            headers[4],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3],
        );
        let rule = "-".repeat(header_line.len());

        out.push_str(&header_line);
        out.push('\n');
        out.push_str(&rule);
        out.push('\n');

        for row in &formatted {
            out.push_str(&format!(
                "{:<w0$} | {:>w1$} | {:>w2$} | {:<w3$} | {}\n",
                row[0],
                row[1],
                row[2],
                row[3],
                row[4],
                w0 = widths[0],
                w1 = widths[1],
                w2 = widths[2],
                w3 = widths[3],
            ));
        }

        out.push_str(&rule);
        out.push('\n');
        out.push_str(&format!(
            "SUMMARY: {} PASS / {} WARN / {} FAIL  (total {})\n",
            self.pass,
            self.warn,
            self.fail,
            self.rows.len()
        ));
        out
    }
}

// ---------------------------------------------------------------------------
// Minimal RFC 6455 WebSocket client over tokio + tokio-openssl
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedWsUrl {
    use_tls: bool,
    host: String,
    port: u16,
    path_and_query: String,
    host_header: String,
}

fn parse_ws_url(url: &str) -> Result<ParsedWsUrl, String> {
    let (use_tls, rest) = if let Some(r) = url.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("ws://") {
        (false, r)
    } else {
        return Err(format!("URL must start with ws:// or wss://: {url}"));
    };

    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let suffix = &rest[idx..];
            let pq = if suffix.starts_with('?') {
                format!("/{suffix}")
            } else {
                suffix.to_string()
            };
            (&rest[..idx], pq)
        }
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() {
        return Err(format!("missing host in URL: {url}"));
    }

    let default_port = if use_tls { 443 } else { 80 };
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let close = after_bracket
            .find(']')
            .ok_or_else(|| format!("unclosed IPv6 bracket in URL: {url}"))?;
        let h = &after_bracket[..close];
        let rem = &after_bracket[close + 1..];
        let p = if rem.is_empty() {
            default_port
        } else if let Some(port_str) = rem.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port in URL: {url}"))?
        } else {
            return Err(format!("invalid authority in URL: {url}"));
        };
        (h.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port in URL: {url}"))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty() {
        return Err(format!("empty host in URL: {url}"));
    }

    let is_ipv6 = host.contains(':');
    let host_disp = if is_ipv6 {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if (use_tls && port == 443) || (!use_tls && port == 80) {
        host_disp
    } else {
        format!("{host_disp}:{port}")
    };

    Ok(ParsedWsUrl {
        use_tls,
        host,
        port,
        path_and_query,
        host_header,
    })
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn encode_ws_frame(opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let len = payload.len();
    let extra = if len < 126 {
        0
    } else if len <= u16::MAX as usize {
        2
    } else {
        8
    };
    let mut frame = Vec::with_capacity(2 + extra + 4 + len);
    frame.push(0x80 | (opcode & 0x0F));
    if len < 126 {
        frame.push(0x80 | (len as u8));
    } else if len <= u16::MAX as usize {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i & 3]);
    }
    frame
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    rand_bytes(&mut buf).map_err(|e| format!("rand_bytes failed: {e}"))?;
    Ok(buf)
}

enum WsStream {
    Plain(TcpStream),
    Tls(Box<SslStream<TcpStream>>),
}

impl AsyncRead for WsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            WsStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            WsStream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            WsStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            WsStream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            WsStream::Plain(s) => Pin::new(s).poll_flush(cx),
            WsStream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            WsStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            WsStream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

async fn recv_exact_buffered<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    n: usize,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let mut tmp = [0u8; 8192];
    while buf.len() < n {
        let now = Instant::now();
        if now >= deadline {
            return Err(format!("timed out waiting for {n} bytes"));
        }
        let rem = deadline - now;
        let read_res = timeout(rem, stream.read(&mut tmp))
            .await
            .map_err(|_| "socket read timeout".to_string())?
            .map_err(|e| format!("socket read error: {e}"))?;
        if read_res == 0 {
            return Err("connection closed by peer (EOF)".to_string());
        }
        buf.extend_from_slice(&tmp[..read_res]);
    }
    let out = buf[..n].to_vec();
    buf.drain(..n);
    Ok(out)
}

async fn send_ws_frame_on<S: AsyncWrite + Unpin>(
    stream: &mut S,
    opcode: u8,
    payload: &[u8],
) -> Result<(), String> {
    let mask = random_bytes::<4>()?;
    let frame = encode_ws_frame(opcode, payload, mask);
    stream
        .write_all(&frame)
        .await
        .map_err(|e| format!("socket write error: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("socket flush error: {e}"))?;
    Ok(())
}

async fn recv_ws_message_on<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let mut fragments: Vec<u8> = Vec::new();
    let mut msg_opcode: Option<u8> = None;

    loop {
        let hdr = recv_exact_buffered(stream, buf, 2, deadline).await?;
        let fin = (hdr[0] & 0x80) != 0;
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        let len_byte = hdr[1] & 0x7F;

        let length: usize = match len_byte {
            0..=125 => len_byte as usize,
            126 => {
                let ext = recv_exact_buffered(stream, buf, 2, deadline).await?;
                u16::from_be_bytes([ext[0], ext[1]]) as usize
            }
            127 => {
                let ext = recv_exact_buffered(stream, buf, 8, deadline).await?;
                let len64 = u64::from_be_bytes([
                    ext[0], ext[1], ext[2], ext[3], ext[4], ext[5], ext[6], ext[7],
                ]);
                usize::try_from(len64)
                    .map_err(|_| format!("frame length {len64} exceeds platform usize"))?
            }
            _ => unreachable!(),
        };

        let mask_key = if masked {
            let mk = recv_exact_buffered(stream, buf, 4, deadline).await?;
            Some([mk[0], mk[1], mk[2], mk[3]])
        } else {
            None
        };

        let mut payload = if length > 0 {
            recv_exact_buffered(stream, buf, length, deadline).await?
        } else {
            Vec::new()
        };

        if let Some(mk) = mask_key {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mk[i & 3];
            }
        }

        match opcode {
            0x9 => {
                // Ping -> reply with Pong echoing payload
                send_ws_frame_on(stream, 0xA, &payload).await?;
                continue;
            }
            0xA => {
                // Unsolicited Pong
                continue;
            }
            0x8 => {
                // Close
                let code = if payload.len() >= 2 {
                    u16::from_be_bytes([payload[0], payload[1]])
                } else {
                    1000
                };
                return Err(format!("WebSocket closed by peer (code={code})"));
            }
            0x0 => {
                // Continuation frame
                if msg_opcode.is_none() {
                    return Err("unexpected continuation frame".to_string());
                }
                fragments.extend_from_slice(&payload);
            }
            _ => {
                // Data frame (text = 0x1, binary = 0x2)
                msg_opcode = Some(opcode);
                fragments = payload;
            }
        }

        if fin {
            return Ok(fragments);
        }
    }
}

struct WsClient {
    url: String,
    timeout: Duration,
    stream: Option<WsStream>,
    buf: Vec<u8>,
    next_id: u64,
    pushes: Vec<Value>,
}

impl WsClient {
    fn new(url: &str, timeout: Duration) -> Self {
        Self {
            url: url.to_string(),
            timeout,
            stream: None,
            buf: Vec::new(),
            next_id: 1,
            pushes: Vec::new(),
        }
    }

    async fn connect(&mut self) -> Result<(), String> {
        self.close().await;
        let parsed = parse_ws_url(&self.url)?;
        let deadline = Instant::now() + self.timeout;

        let tcp = timeout(
            self.timeout,
            TcpStream::connect((parsed.host.as_str(), parsed.port)),
        )
        .await
        .map_err(|_| format!("connect timeout to {}:{}", parsed.host, parsed.port))?
        .map_err(|e| format!("TCP connect failed: {e}"))?;
        let _ = tcp.set_nodelay(true);

        let mut stream = if parsed.use_tls {
            let mut builder = SslConnector::builder(SslMethod::tls())
                .map_err(|e| format!("TLS builder failed: {e}"))?;
            let _ = builder.set_default_verify_paths();
            for ca_file in [
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/cert.pem",
            ] {
                if std::path::Path::new(ca_file).exists() {
                    let _ = builder.set_ca_file(ca_file);
                    break;
                }
            }
            let connector = builder.build();
            let ssl = connector
                .configure()
                .map_err(|e| format!("TLS configure failed: {e}"))?
                .into_ssl(&parsed.host)
                .map_err(|e| format!("TLS SNI failed: {e}"))?;
            let mut tls_stream =
                SslStream::new(ssl, tcp).map_err(|e| format!("SslStream::new failed: {e}"))?;
            let rem = deadline.saturating_duration_since(Instant::now());
            timeout(rem, Pin::new(&mut tls_stream).connect())
                .await
                .map_err(|_| "TLS handshake timeout".to_string())?
                .map_err(|e| format!("TLS handshake failed: {e}"))?;
            WsStream::Tls(Box::new(tls_stream))
        } else {
            WsStream::Plain(tcp)
        };

        let key_bytes = random_bytes::<16>()?;
        let ws_key = base64_encode(&key_bytes);
        let req = format!(
            "GET {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             User-Agent: xrpl-pitwall-parity/1.0\r\n\
             \r\n",
            parsed.path_and_query, parsed.host_header, ws_key
        );

        let rem = deadline.saturating_duration_since(Instant::now());
        timeout(rem, async {
            stream
                .write_all(req.as_bytes())
                .await
                .map_err(|e| format!("handshake write failed: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("handshake flush failed: {e}"))
        })
        .await
        .map_err(|_| "handshake write timeout".to_string())??;

        let mut header_buf: Vec<u8> = Vec::with_capacity(1024);
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            let now = Instant::now();
            if now >= deadline {
                return Err("WebSocket handshake timeout".to_string());
            }
            let n = timeout(deadline - now, stream.read(&mut tmp))
                .await
                .map_err(|_| "WebSocket handshake read timeout".to_string())?
                .map_err(|e| format!("handshake read failed: {e}"))?;
            if n == 0 {
                return Err("connection closed during WebSocket handshake".to_string());
            }
            header_buf.extend_from_slice(&tmp[..n]);
            if header_buf.len() > 65536 {
                return Err("HTTP handshake header exceeded 64 KiB".to_string());
            }
        };

        let header_text = String::from_utf8_lossy(&header_buf[..header_end]);
        let status_line = header_text.split("\r\n").next().unwrap_or("");
        if !status_line.contains(" 101 ") {
            return Err(format!("handshake failed: {status_line}"));
        }

        let leftover = header_buf[header_end + 4..].to_vec();
        self.stream = Some(stream);
        self.buf = leftover;
        Ok(())
    }

    async fn close(&mut self) {
        if let Some(mut stream) = self.stream.take() {
            let _ = timeout(
                Duration::from_millis(500),
                send_ws_frame_on(&mut stream, 0x8, &[]),
            )
            .await;
            let _ = timeout(Duration::from_millis(500), stream.shutdown()).await;
        }
        self.buf.clear();
    }

    async fn rpc(&mut self, payload: &Value, custom_timeout: Option<Duration>) -> EndpointCall {
        if self.stream.is_none() {
            if let Err(e) = self.connect().await {
                return EndpointCall {
                    resp: None,
                    ms: 0.0,
                    nbytes: 0,
                    err: Some(format!("connect: {e}")),
                };
            }
        }

        let req_id = self.next_id;
        self.next_id += 1;

        let mut req = payload.clone();
        if let Some(obj) = req.as_object_mut() {
            obj.insert("id".to_string(), json!(req_id));
        }

        let text = match serde_json::to_string(&req) {
            Ok(s) => s,
            Err(e) => {
                return EndpointCall {
                    resp: None,
                    ms: 0.0,
                    nbytes: 0,
                    err: Some(format!("serialize: {e}")),
                };
            }
        };

        let t0 = Instant::now();
        let eff_timeout = custom_timeout.unwrap_or(self.timeout);
        let deadline = t0 + eff_timeout;

        let res: Result<(Value, usize), String> = async {
            let stream = self
                .stream
                .as_mut()
                .ok_or_else(|| "not connected".to_string())?;
            send_ws_frame_on(stream, 0x1, text.as_bytes()).await?;
            loop {
                if Instant::now() >= deadline {
                    return Err("RPC response timeout".to_string());
                }
                let raw = recv_ws_message_on(stream, &mut self.buf, deadline).await?;
                let nbytes = raw.len();
                let data: Value = serde_json::from_slice(&raw)
                    .map_err(|e| format!("invalid JSON response: {e}"))?;
                if data.get("id").and_then(Value::as_u64) == Some(req_id) {
                    return Ok((data, nbytes));
                }
                // Buffer unsolicited subscription pushes (e.g. ledgerClosed)
                self.pushes.push(data);
            }
        }
        .await;

        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        match res {
            Ok((data, nbytes)) => EndpointCall {
                resp: Some(data),
                ms: elapsed_ms,
                nbytes,
                err: None,
            },
            Err(e) => {
                self.close().await;
                EndpointCall {
                    resp: None,
                    ms: elapsed_ms,
                    nbytes: 0,
                    err: Some(e),
                }
            }
        }
    }

    async fn wait_for_push(&mut self, push_type: &str, wait_timeout: Duration) -> Option<Value> {
        if let Some(pos) = self
            .pushes
            .iter()
            .position(|m| m.get("type").and_then(Value::as_str) == Some(push_type))
        {
            return Some(self.pushes.remove(pos));
        }
        let stream = self.stream.as_mut()?;
        let deadline = Instant::now() + wait_timeout;
        while Instant::now() < deadline {
            let raw = match recv_ws_message_on(stream, &mut self.buf, deadline).await {
                Ok(r) => r,
                Err(_) => return None,
            };
            let data: Value = match serde_json::from_slice(&raw) {
                Ok(v) => v,
                Err(_) => return None,
            };
            if data.get("type").and_then(Value::as_str) == Some(push_type) {
                return Some(data);
            }
            self.pushes.push(data);
        }
        None
    }
}

#[derive(Debug, Clone)]
struct EndpointCall {
    resp: Option<Value>,
    ms: f64,
    nbytes: usize,
    err: Option<String>,
}

async fn call_both(
    target: &mut WsClient,
    ref_client: &mut WsClient,
    payload: &Value,
) -> (EndpointCall, EndpointCall) {
    tokio::join!(target.rpc(payload, None), ref_client.rpc(payload, None))
}

// ---------------------------------------------------------------------------
// Parity helpers
// ---------------------------------------------------------------------------

fn make_unfunded_xrpl_address(seed_label: &[u8]) -> String {
    let hash = sha256(seed_label);
    let mut payload = [0u8; 21];
    payload[0] = 0x00;
    payload[1..21].copy_from_slice(&hash[..20]);
    let checksum = sha256(&sha256(&payload));
    let mut raw = [0u8; 25];
    raw[..21].copy_from_slice(&payload);
    raw[21..25].copy_from_slice(&checksum[..4]);

    // Base58 encode with XRPL alphabet
    let mut digits: Vec<u8> = Vec::new();
    for &byte in &raw {
        let mut carry = byte as u32;
        for d in &mut digits {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    for &byte in &raw {
        if byte == 0 {
            digits.push(0);
        } else {
            break;
        }
    }
    digits.reverse();
    digits
        .into_iter()
        .map(|idx| XRPL_B58_ALPHABET[idx as usize] as char)
        .collect()
}

fn is_hex(val: Option<&Value>, exact_len: Option<usize>) -> bool {
    let Some(s) = val.and_then(Value::as_str) else {
        return false;
    };
    if s.is_empty() {
        return false;
    }
    if let Some(len) = exact_len {
        if s.len() != len {
            return false;
        }
    }
    s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn tx_hash(entry: &Value) -> Option<String> {
    if let Some(h) = entry.get("hash").and_then(Value::as_str) {
        return Some(h.to_string());
    }
    if let Some(h) = entry
        .get("tx")
        .and_then(|t| t.get("hash"))
        .and_then(Value::as_str)
    {
        return Some(h.to_string());
    }
    if let Some(h) = entry
        .get("tx_json")
        .and_then(|t| t.get("hash"))
        .and_then(Value::as_str)
    {
        return Some(h.to_string());
    }
    None
}

fn tx_ledger_index(entry: &Value) -> Option<u64> {
    if let Some(li) = entry.get("ledger_index").and_then(Value::as_u64) {
        return Some(li);
    }
    if let Some(li) = entry
        .get("tx")
        .and_then(|t| t.get("ledger_index"))
        .and_then(Value::as_u64)
    {
        return Some(li);
    }
    if let Some(li) = entry
        .get("tx_json")
        .and_then(|t| t.get("ledger_index"))
        .and_then(Value::as_u64)
    {
        return Some(li);
    }
    None
}

fn tx_sort_key(entry: &Value) -> (u64, u64) {
    let li = tx_ledger_index(entry).unwrap_or(0);
    let ti = entry
        .get("meta")
        .and_then(|m| m.get("TransactionIndex"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    (li, ti)
}

fn check_transport_and_success(
    t: &EndpointCall,
    r: &EndpointCall,
) -> Option<(ParityStatus, String)> {
    if let Some(e) = &t.err {
        return Some((ParityStatus::Fail, format!("target transport err: {e}")));
    }
    if let Some(e) = &r.err {
        return Some((
            ParityStatus::Warn,
            format!("ref transport err (target ok): {e}"),
        ));
    }
    let tr = t.resp.as_ref()?;
    let rr = r.resp.as_ref()?;
    let t_status = tr.get("status").and_then(Value::as_str);
    let r_status = rr.get("status").and_then(Value::as_str);
    if t_status != Some("success") {
        let t_err = tr.get("error").and_then(Value::as_str).unwrap_or("none");
        return Some((
            ParityStatus::Fail,
            format!(
                "target status={} err={t_err}",
                t_status.unwrap_or("missing")
            ),
        ));
    }
    if r_status != Some("success") {
        let r_err = rr.get("error").and_then(Value::as_str).unwrap_or("none");
        return Some((
            ParityStatus::Warn,
            format!("ref status={} err={r_err}", r_status.unwrap_or("missing")),
        ));
    }
    None
}

fn make_row(
    name: &str,
    t: &EndpointCall,
    r: &EndpointCall,
    status: ParityStatus,
    notes: impl Into<String>,
) -> ParityRow {
    ParityRow {
        name: name.to_string(),
        target_ms: t.ms,
        target_bytes: t.nbytes,
        ref_ms: r.ms,
        ref_bytes: r.nbytes,
        status,
        notes: notes.into(),
        target_err: t.err.clone(),
        ref_err: r.err.clone(),
    }
}

fn fmt_metrics(ms: f64, nbytes: usize, err: Option<&str>) -> String {
    if err.is_some() {
        return "ERR".to_string();
    }
    let b_str = if nbytes >= 10_240 {
        format!("{:.1}KiB", nbytes as f64 / 1024.0)
    } else {
        format!("{nbytes}B")
    };
    format!("{ms:6.1}ms, {b_str:>8}")
}

fn json_result(call: &EndpointCall) -> &Value {
    call.resp
        .as_ref()
        .and_then(|v| v.get("result"))
        .unwrap_or(&Value::Null)
}

fn is_sorted_desc<T: Ord>(slice: &[T]) -> bool {
    slice.windows(2).all(|w| w[0] >= w[1])
}

fn is_sorted_asc<T: Ord>(slice: &[T]) -> bool {
    slice.windows(2).all(|w| w[0] <= w[1])
}

// ---------------------------------------------------------------------------
// 24 differential parity test cases
// ---------------------------------------------------------------------------

async fn test_fee(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let (t, r) = call_both(target, ref_c, &json!({"command": "fee"})).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("fee", &t, &r, st, note);
    }
    let (tr, rr) = (json_result(&t), json_result(&r));
    let t_base = tr.get("drops").and_then(|d| d.get("base_fee"));
    let r_base = rr.get("drops").and_then(|d| d.get("base_fee"));
    let t_idx = tr.get("ledger_current_index").and_then(Value::as_u64);
    let r_idx = rr.get("ledger_current_index").and_then(Value::as_u64);
    if t_base.is_none() || t_idx.is_none() {
        return make_row(
            "fee",
            &t,
            &r,
            ParityStatus::Fail,
            "missing drops.base_fee or ledger_current_index",
        );
    }
    if t_base != r_base {
        return make_row(
            "fee",
            &t,
            &r,
            ParityStatus::Fail,
            format!("base_fee mismatch target={t_base:?} ref={r_base:?}"),
        );
    }
    let skew = match (t_idx, r_idx) {
        (Some(a), Some(b)) => a.abs_diff(b),
        _ => 0,
    };
    let status = if skew <= 5 {
        ParityStatus::Pass
    } else {
        ParityStatus::Warn
    };
    let base_disp = t_base
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| t_base.map(Value::to_string).unwrap_or_default());
    make_row(
        "fee",
        &t,
        &r,
        status,
        format!("base_fee={base_disp} skew={skew} ledgers"),
    )
}

async fn test_server_info(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let (t, r) = call_both(target, ref_c, &json!({"command": "server_info"})).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("server_info", &t, &r, st, note);
    }
    let ti = json_result(&t).get("info").unwrap_or(&Value::Null);
    let ri = json_result(&r).get("info").unwrap_or(&Value::Null);
    let t_seq = ti
        .get("validated_ledger")
        .and_then(|v| v.get("seq"))
        .and_then(Value::as_u64);
    let r_seq = ri
        .get("validated_ledger")
        .and_then(|v| v.get("seq"))
        .and_then(Value::as_u64);
    let t_state = ti
        .get("server_state")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let has_complete = ti
        .get("complete_ledgers")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    let Some(t_seq) = t_seq else {
        return make_row(
            "server_info",
            &t,
            &r,
            ParityStatus::Fail,
            "missing validated_ledger.seq or complete_ledgers",
        );
    };
    if !has_complete {
        return make_row(
            "server_info",
            &t,
            &r,
            ParityStatus::Fail,
            "missing validated_ledger.seq or complete_ledgers",
        );
    }
    let skew = r_seq.map(|rs| t_seq.abs_diff(rs)).unwrap_or(0);
    let status = if skew <= 5 {
        ParityStatus::Pass
    } else {
        ParityStatus::Warn
    };
    make_row(
        "server_info",
        &t,
        &r,
        status,
        format!("state={t_state} seq={t_seq} skew={skew}"),
    )
}

async fn test_ledger_closed(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let (t, r) = call_both(target, ref_c, &json!({"command": "ledger_closed"})).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("ledger_closed", &t, &r, st, note);
    }
    let (tr, rr) = (json_result(&t), json_result(&r));
    let t_idx = tr.get("ledger_index").and_then(Value::as_u64);
    let r_idx = rr.get("ledger_index").and_then(Value::as_u64);
    let t_hash = tr.get("ledger_hash");
    let r_hash = rr.get("ledger_hash");
    let Some(t_idx) = t_idx else {
        return make_row(
            "ledger_closed",
            &t,
            &r,
            ParityStatus::Fail,
            "invalid ledger_index or ledger_hash",
        );
    };
    if !is_hex(t_hash, Some(64)) {
        return make_row(
            "ledger_closed",
            &t,
            &r,
            ParityStatus::Fail,
            "invalid ledger_index or ledger_hash",
        );
    }
    if Some(t_idx) == r_idx && t_hash != r_hash {
        return make_row(
            "ledger_closed",
            &t,
            &r,
            ParityStatus::Fail,
            format!("hash mismatch at #{t_idx}"),
        );
    }
    let skew = r_idx.map(|ri| t_idx.abs_diff(ri)).unwrap_or(0);
    let status = if skew <= 3 {
        ParityStatus::Pass
    } else {
        ParityStatus::Warn
    };
    let eq = if Some(t_idx) == r_idx {
        "hash=MATCH".to_string()
    } else {
        format!("skew={skew}")
    };
    make_row("ledger_closed", &t, &r, status, format!("#{t_idx} ({eq})"))
}

async fn test_ledger_current(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let (t, r) = call_both(target, ref_c, &json!({"command": "ledger_current"})).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("ledger_current", &t, &r, st, note);
    }
    let t_idx = json_result(&t)
        .get("ledger_current_index")
        .and_then(Value::as_u64);
    let r_idx = json_result(&r)
        .get("ledger_current_index")
        .and_then(Value::as_u64);
    let Some(t_idx) = t_idx else {
        return make_row(
            "ledger_current",
            &t,
            &r,
            ParityStatus::Fail,
            "missing ledger_current_index",
        );
    };
    let skew = r_idx.map(|ri| t_idx.abs_diff(ri)).unwrap_or(0);
    let status = if skew <= 3 {
        ParityStatus::Pass
    } else {
        ParityStatus::Warn
    };
    make_row(
        "ledger_current",
        &t,
        &r,
        status,
        format!("#{t_idx} (skew={skew})"),
    )
}

async fn test_ledger_validated(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let req = json!({
        "command": "ledger",
        "ledger_index": "validated",
        "transactions": false
    });
    let (t, r) = call_both(target, ref_c, &req).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("ledger_validated", &t, &r, st, note);
    }
    let (tr, rr) = (json_result(&t), json_result(&r));
    let tl = tr.get("ledger").unwrap_or(&Value::Null);
    let rl = rr.get("ledger").unwrap_or(&Value::Null);
    let t_idx = tr.get("ledger_index").and_then(Value::as_u64);
    let r_idx = rr.get("ledger_index").and_then(Value::as_u64);
    let t_hash = tl.get("ledger_hash");
    let r_hash = rl.get("ledger_hash");
    if tr.get("validated").and_then(Value::as_bool) != Some(true) || !is_hex(t_hash, Some(64)) {
        return make_row(
            "ledger_validated",
            &t,
            &r,
            ParityStatus::Fail,
            "missing validated=true or ledger_hash",
        );
    }
    if t_idx.is_some() && t_idx == r_idx && t_hash != r_hash {
        return make_row(
            "ledger_validated",
            &t,
            &r,
            ParityStatus::Fail,
            format!("hash mismatch at #{}", t_idx.unwrap_or(0)),
        );
    }
    let skew = match (t_idx, r_idx) {
        (Some(a), Some(b)) => a.abs_diff(b),
        _ => 0,
    };
    let status = if skew <= 3 {
        ParityStatus::Pass
    } else {
        ParityStatus::Warn
    };
    make_row(
        "ledger_validated",
        &t,
        &r,
        status,
        format!("#{} validated=true skew={skew}", t_idx.unwrap_or(0)),
    )
}

async fn test_ledger_historical(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let req = json!({
        "command": "ledger",
        "ledger_index": HIST_LEDGER,
        "transactions": true
    });
    let (t, r) = call_both(target, ref_c, &req).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("ledger_hist_txs", &t, &r, st, note);
    }
    let tl = json_result(&t).get("ledger").unwrap_or(&Value::Null);
    let rl = json_result(&r).get("ledger").unwrap_or(&Value::Null);
    for field in [
        "ledger_hash",
        "parent_hash",
        "transaction_hash",
        "account_hash",
    ] {
        if tl.get(field) != rl.get(field) {
            return make_row(
                "ledger_hist_txs",
                &t,
                &r,
                ParityStatus::Fail,
                format!("{field} mismatch"),
            );
        }
    }
    let t_txs: Vec<&str> = tl
        .get("transactions")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let r_txs: Vec<&str> = rl
        .get("transactions")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let t_set: HashSet<&str> = t_txs.iter().copied().collect();
    let r_set: HashSet<&str> = r_txs.iter().copied().collect();
    if t_txs.len() != r_txs.len() || t_set != r_set {
        return make_row(
            "ledger_hist_txs",
            &t,
            &r,
            ParityStatus::Fail,
            format!(
                "tx list mismatch target={} ref={}",
                t_txs.len(),
                r_txs.len()
            ),
        );
    }
    make_row(
        "ledger_hist_txs",
        &t,
        &r,
        ParityStatus::Pass,
        format!("#{HIST_LEDGER} hash+txs({}) exact match", t_txs.len()),
    )
}

async fn test_account_info_amm(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let req = json!({
        "command": "account_info",
        "account": AMM_ACCOUNT,
        "ledger_index": "validated"
    });
    let (t, r) = call_both(target, ref_c, &req).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("account_info_amm", &t, &r, st, note);
    }
    let (tr, rr) = (json_result(&t), json_result(&r));
    let ta = tr.get("account_data").unwrap_or(&Value::Null);
    let ra = rr.get("account_data").unwrap_or(&Value::Null);
    if ta.get("Account").and_then(Value::as_str) != Some(AMM_ACCOUNT)
        || ta.get("AMMID") != ra.get("AMMID")
    {
        return make_row(
            "account_info_amm",
            &t,
            &r,
            ParityStatus::Fail,
            "Account or AMMID mismatch",
        );
    }
    if tr.get("ledger_index") == rr.get("ledger_index") && ta.get("Balance") != ra.get("Balance") {
        return make_row(
            "account_info_amm",
            &t,
            &r,
            ParityStatus::Fail,
            "Balance mismatch at same ledger",
        );
    }
    let bal = ta.get("Balance").and_then(Value::as_str).unwrap_or("?");
    make_row(
        "account_info_amm",
        &t,
        &r,
        ParityStatus::Pass,
        format!("AMMID match bal={bal}"),
    )
}

async fn test_account_info_classic(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let req = json!({
        "command": "account_info",
        "account": CLASSIC_ACCOUNT,
        "ledger_index": "validated"
    });
    let (t, r) = call_both(target, ref_c, &req).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("account_info_classic", &t, &r, st, note);
    }
    let (tr, rr) = (json_result(&t), json_result(&r));
    let ta = tr.get("account_data").unwrap_or(&Value::Null);
    let ra = rr.get("account_data").unwrap_or(&Value::Null);
    let bal = ta.get("Balance").and_then(Value::as_str);
    if ta.get("Account").and_then(Value::as_str) != Some(CLASSIC_ACCOUNT)
        || bal.is_none_or(str::is_empty)
    {
        return make_row(
            "account_info_classic",
            &t,
            &r,
            ParityStatus::Fail,
            "Account or Balance missing",
        );
    }
    if tr.get("ledger_index") == rr.get("ledger_index") && ta.get("Sequence") != ra.get("Sequence")
    {
        return make_row(
            "account_info_classic",
            &t,
            &r,
            ParityStatus::Fail,
            "Sequence mismatch at same ledger",
        );
    }
    let seq = ta
        .get("Sequence")
        .map(Value::to_string)
        .unwrap_or_else(|| "?".to_string());
    make_row(
        "account_info_classic",
        &t,
        &r,
        ParityStatus::Pass,
        format!("seq={seq} bal={}", bal.unwrap_or("?")),
    )
}

async fn test_account_lines(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let req = json!({
        "command": "account_lines",
        "account": CLASSIC_ACCOUNT,
        "ledger_index": "validated",
        "limit": 5
    });
    let (t, r) = call_both(target, ref_c, &req).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("account_lines", &t, &r, st, note);
    }
    let tl = json_result(&t).get("lines").and_then(Value::as_array);
    let rl = json_result(&r).get("lines").and_then(Value::as_array);
    let (Some(tl), Some(rl)) = (tl, rl) else {
        return make_row(
            "account_lines",
            &t,
            &r,
            ParityStatus::Fail,
            "lines field not a list",
        );
    };
    if tl.len() != rl.len() {
        return make_row(
            "account_lines",
            &t,
            &r,
            ParityStatus::Warn,
            format!("count diff target={} ref={}", tl.len(), rl.len()),
        );
    }
    make_row(
        "account_lines",
        &t,
        &r,
        ParityStatus::Pass,
        format!("lines={} match", tl.len()),
    )
}

async fn test_account_objects(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let req = json!({
        "command": "account_objects",
        "account": AMM_ACCOUNT,
        "ledger_index": "validated",
        "limit": 5
    });
    let (t, r) = call_both(target, ref_c, &req).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("account_objects", &t, &r, st, note);
    }
    let to = json_result(&t)
        .get("account_objects")
        .and_then(Value::as_array);
    let ro = json_result(&r)
        .get("account_objects")
        .and_then(Value::as_array);
    let (Some(to), Some(ro)) = (to, ro) else {
        return make_row(
            "account_objects",
            &t,
            &r,
            ParityStatus::Fail,
            "account_objects not a list",
        );
    };
    if to.len() != ro.len() {
        return make_row(
            "account_objects",
            &t,
            &r,
            ParityStatus::Warn,
            format!("count diff target={} ref={}", to.len(), ro.len()),
        );
    }
    let mut t_types: Vec<&str> = to
        .iter()
        .map(|o| {
            o.get("LedgerEntryType")
                .and_then(Value::as_str)
                .unwrap_or("")
        })
        .collect();
    let mut r_types: Vec<&str> = ro
        .iter()
        .map(|o| {
            o.get("LedgerEntryType")
                .and_then(Value::as_str)
                .unwrap_or("")
        })
        .collect();
    t_types.sort_unstable();
    r_types.sort_unstable();
    let status = if t_types == r_types {
        ParityStatus::Pass
    } else {
        ParityStatus::Warn
    };
    let mut uniq = t_types.clone();
    uniq.dedup();
    make_row(
        "account_objects",
        &t,
        &r,
        status,
        format!("objs={} types={}", to.len(), uniq.join(",")),
    )
}

async fn test_book_offers(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let req = json!({
        "command": "book_offers",
        "taker_gets": {"currency": "XRP"},
        "taker_pays": {"currency": "USD", "issuer": BITSTAMP_ISSUER},
        "ledger_index": "validated",
        "limit": 5
    });
    let (t, r) = call_both(target, ref_c, &req).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("book_offers", &t, &r, st, note);
    }
    let to = json_result(&t).get("offers").and_then(Value::as_array);
    let ro = json_result(&r).get("offers").and_then(Value::as_array);
    let (Some(to), Some(ro)) = (to, ro) else {
        return make_row(
            "book_offers",
            &t,
            &r,
            ParityStatus::Fail,
            "offers not a list",
        );
    };
    if to.is_empty() && !ro.is_empty() {
        return make_row(
            "book_offers",
            &t,
            &r,
            ParityStatus::Fail,
            format!("empty offers (ref={})", ro.len()),
        );
    }
    let status = if to.len() == ro.len() {
        ParityStatus::Pass
    } else {
        ParityStatus::Warn
    };
    make_row(
        "book_offers",
        &t,
        &r,
        status,
        format!("offers target={} ref={}", to.len(), ro.len()),
    )
}

async fn test_amm_info(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let req = json!({
        "command": "amm_info",
        "amm_account": AMM_ACCOUNT,
        "ledger_index": "validated"
    });
    let (t, r) = call_both(target, ref_c, &req).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("amm_info", &t, &r, st, note);
    }
    let ta = json_result(&t).get("amm").unwrap_or(&Value::Null);
    let ra = json_result(&r).get("amm").unwrap_or(&Value::Null);
    if ta.get("account").and_then(Value::as_str) != Some(AMM_ACCOUNT) {
        return make_row(
            "amm_info",
            &t,
            &r,
            ParityStatus::Fail,
            "amm.account mismatch",
        );
    }
    if ta.get("lp_token").and_then(|v| v.get("currency"))
        != ra.get("lp_token").and_then(|v| v.get("currency"))
    {
        return make_row(
            "amm_info",
            &t,
            &r,
            ParityStatus::Fail,
            "lp_token currency mismatch",
        );
    }
    if ta.get("trading_fee") != ra.get("trading_fee") {
        return make_row(
            "amm_info",
            &t,
            &r,
            ParityStatus::Fail,
            "trading_fee mismatch",
        );
    }
    let fee = ta
        .get("trading_fee")
        .map(Value::to_string)
        .unwrap_or_else(|| "?".to_string());
    make_row(
        "amm_info",
        &t,
        &r,
        ParityStatus::Pass,
        format!("fee={fee} lp_token match"),
    )
}

async fn test_account_tx_tip_20(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let req = json!({
        "command": "account_tx",
        "account": AMM_ACCOUNT,
        "limit": 20
    });
    let (t, r) = call_both(target, ref_c, &req).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("account_tx_tip_20", &t, &r, st, note);
    }
    let ttxs = json_result(&t)
        .get("transactions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let rtxs = json_result(&r)
        .get("transactions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if ttxs.len() != 20 {
        return make_row(
            "account_tx_tip_20",
            &t,
            &r,
            ParityStatus::Fail,
            format!("expected 20 txs, got {}", ttxs.len()),
        );
    }
    let keys: Vec<(u64, u64)> = ttxs.iter().map(tx_sort_key).collect();
    if !is_sorted_desc(&keys) {
        return make_row(
            "account_tx_tip_20",
            &t,
            &r,
            ParityStatus::Fail,
            "not in descending order",
        );
    }
    if t.nbytes <= 65_536 {
        return make_row(
            "account_tx_tip_20",
            &t,
            &r,
            ParityStatus::Fail,
            format!("payload {}B <= 64 KiB", t.nbytes),
        );
    }
    let t_hashes: HashSet<String> = ttxs.iter().filter_map(tx_hash).collect();
    let r_hashes: HashSet<String> = rtxs.iter().filter_map(tx_hash).collect();
    let overlap = t_hashes.intersection(&r_hashes).count();
    let status = if overlap >= 15 {
        ParityStatus::Pass
    } else {
        ParityStatus::Warn
    };
    make_row(
        "account_tx_tip_20",
        &t,
        &r,
        status,
        format!(
            "20 txs, {:.1}KiB (>64KiB), overlap={overlap}/20",
            t.nbytes as f64 / 1024.0
        ),
    )
}

async fn test_account_tx_hist_paginated(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let req1 = json!({
        "command": "account_tx",
        "account": AMM_ACCOUNT,
        "ledger_index_max": HIST_LEDGER,
        "limit": 5
    });
    let (t1, r1) = call_both(target, ref_c, &req1).await;
    if let Some((st, note)) = check_transport_and_success(&t1, &r1) {
        return make_row("account_tx_hist_p1+p2", &t1, &r1, st, format!("p1: {note}"));
    }
    let (tr1, rr1) = (json_result(&t1), json_result(&r1));
    let Some(t_marker) = tr1.get("marker").filter(|v| !v.is_null()).cloned() else {
        return make_row(
            "account_tx_hist_p1+p2",
            &t1,
            &r1,
            ParityStatus::Fail,
            "p1 missing marker",
        );
    };
    let r_marker = rr1
        .get("marker")
        .filter(|v| !v.is_null())
        .cloned()
        .unwrap_or_else(|| t_marker.clone());

    let t_h1: Vec<Option<String>> = tr1
        .get("transactions")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(tx_hash).collect())
        .unwrap_or_default();
    let r_h1: Vec<Option<String>> = rr1
        .get("transactions")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(tx_hash).collect())
        .unwrap_or_default();
    if t_h1.len() != 5 || t_h1 != r_h1 {
        return make_row(
            "account_tx_hist_p1+p2",
            &t1,
            &r1,
            ParityStatus::Fail,
            format!("p1 hash mismatch ({} vs {})", t_h1.len(), r_h1.len()),
        );
    }

    let mut req2_t = req1.clone();
    req2_t["marker"] = t_marker;
    let mut req2_r = req1;
    req2_r["marker"] = r_marker;

    let (t2, r2) = tokio::join!(target.rpc(&req2_t, None), ref_c.rpc(&req2_r, None));
    let tot_t = EndpointCall {
        resp: t2.resp.clone(),
        ms: t1.ms + t2.ms,
        nbytes: t1.nbytes + t2.nbytes,
        err: t2.err.clone(),
    };
    let tot_r = EndpointCall {
        resp: r2.resp.clone(),
        ms: r1.ms + r2.ms,
        nbytes: r1.nbytes + r2.nbytes,
        err: r2.err.clone(),
    };

    if let Some((st, note)) = check_transport_and_success(&t2, &r2) {
        return make_row(
            "account_tx_hist_p1+p2",
            &tot_t,
            &tot_r,
            st,
            format!("p2: {note}"),
        );
    }
    let t_h2: Vec<Option<String>> = json_result(&t2)
        .get("transactions")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(tx_hash).collect())
        .unwrap_or_default();
    let r_h2: Vec<Option<String>> = json_result(&r2)
        .get("transactions")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(tx_hash).collect())
        .unwrap_or_default();

    let s1: HashSet<&Option<String>> = t_h1.iter().collect();
    let s2: HashSet<&Option<String>> = t_h2.iter().collect();
    let overlap = s1.intersection(&s2).count();
    if overlap > 0 {
        return make_row(
            "account_tx_hist_p1+p2",
            &tot_t,
            &tot_r,
            ParityStatus::Fail,
            format!("p1/p2 overlap={overlap}"),
        );
    }
    if t_h2.len() != 5 || t_h2 != r_h2 {
        return make_row(
            "account_tx_hist_p1+p2",
            &tot_t,
            &tot_r,
            ParityStatus::Fail,
            "p2 hash mismatch vs ref",
        );
    }
    make_row(
        "account_tx_hist_p1+p2",
        &tot_t,
        &tot_r,
        ParityStatus::Pass,
        "5+5 exact match, 0 overlap, marker ok",
    )
}

async fn test_account_tx_hist_20(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let req = json!({
        "command": "account_tx",
        "account": AMM_ACCOUNT,
        "ledger_index_max": HIST_LEDGER,
        "limit": 20
    });
    let (t, r) = call_both(target, ref_c, &req).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("account_tx_hist_20", &t, &r, st, note);
    }
    let t_h: Vec<Option<String>> = json_result(&t)
        .get("transactions")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(tx_hash).collect())
        .unwrap_or_default();
    let r_h: Vec<Option<String>> = json_result(&r)
        .get("transactions")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(tx_hash).collect())
        .unwrap_or_default();
    if t_h.len() != 20 || t_h != r_h {
        return make_row(
            "account_tx_hist_20",
            &t,
            &r,
            ParityStatus::Fail,
            format!("mismatch target={} ref={}", t_h.len(), r_h.len()),
        );
    }
    make_row(
        "account_tx_hist_20",
        &t,
        &r,
        ParityStatus::Pass,
        "20 historical txs exact hash+order match",
    )
}

async fn test_account_tx_forward(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let req = json!({
        "command": "account_tx",
        "account": AMM_ACCOUNT,
        "ledger_index_min": HIST_LEDGER_MIN,
        "ledger_index_max": HIST_LEDGER,
        "forward": true,
        "limit": 5
    });
    let (t, r) = call_both(target, ref_c, &req).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("account_tx_forward", &t, &r, st, note);
    }
    let (tr, rr) = (json_result(&t), json_result(&r));
    let ttxs = tr
        .get("transactions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let rtxs = rr
        .get("transactions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let t_lis: Vec<Option<u64>> = ttxs.iter().map(tx_ledger_index).collect();
    if ttxs.len() != 5 || t_lis.iter().any(Option::is_none) {
        return make_row(
            "account_tx_forward",
            &t,
            &r,
            ParityStatus::Fail,
            format!("expected 5 txs, got {}", ttxs.len()),
        );
    }
    let t_lis_u64: Vec<u64> = t_lis.into_iter().flatten().collect();
    if !is_sorted_asc(&t_lis_u64) {
        return make_row(
            "account_tx_forward",
            &t,
            &r,
            ParityStatus::Fail,
            format!("not ascending: {t_lis_u64:?}"),
        );
    }
    if tr.get("marker").is_none_or(Value::is_null) {
        return make_row(
            "account_tx_forward",
            &t,
            &r,
            ParityStatus::Fail,
            "missing marker",
        );
    }
    let t_h: Vec<Option<String>> = ttxs.iter().map(tx_hash).collect();
    let r_h: Vec<Option<String>> = rtxs.iter().map(tx_hash).collect();
    if t_h != r_h {
        return make_row(
            "account_tx_forward",
            &t,
            &r,
            ParityStatus::Fail,
            "hash mismatch vs ref",
        );
    }
    make_row(
        "account_tx_forward",
        &t,
        &r,
        ParityStatus::Pass,
        format!(
            "asc {}..{}, marker+hashes match",
            t_lis_u64[0],
            t_lis_u64[t_lis_u64.len() - 1]
        ),
    )
}

async fn test_account_tx_api_v2(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let req = json!({
        "command": "account_tx",
        "account": AMM_ACCOUNT,
        "ledger_index_max": HIST_LEDGER,
        "limit": 3,
        "api_version": 2
    });
    let (t, r) = call_both(target, ref_c, &req).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("account_tx_api_v2", &t, &r, st, note);
    }
    let ttxs = json_result(&t)
        .get("transactions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let rtxs = json_result(&r)
        .get("transactions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if ttxs.len() != 3 {
        return make_row(
            "account_tx_api_v2",
            &t,
            &r,
            ParityStatus::Fail,
            format!("expected 3 txs, got {}", ttxs.len()),
        );
    }
    for (i, entry) in ttxs.iter().enumerate() {
        if !entry.get("tx_json").is_some_and(Value::is_object) {
            return make_row(
                "account_tx_api_v2",
                &t,
                &r,
                ParityStatus::Fail,
                format!("tx[{i}] missing tx_json"),
            );
        }
        if !is_hex(entry.get("hash"), Some(64)) {
            return make_row(
                "account_tx_api_v2",
                &t,
                &r,
                ParityStatus::Fail,
                format!("tx[{i}] missing hash"),
            );
        }
        let iso_ok = entry
            .get("close_time_iso")
            .and_then(Value::as_str)
            .is_some_and(|s| s.ends_with('Z'));
        if !iso_ok {
            return make_row(
                "account_tx_api_v2",
                &t,
                &r,
                ParityStatus::Fail,
                format!("tx[{i}] invalid close_time_iso"),
            );
        }
    }
    let t_h: Vec<Option<&str>> = ttxs
        .iter()
        .map(|x| x.get("hash").and_then(Value::as_str))
        .collect();
    let r_h: Vec<Option<&str>> = rtxs
        .iter()
        .map(|x| x.get("hash").and_then(Value::as_str))
        .collect();
    if t_h != r_h {
        return make_row(
            "account_tx_api_v2",
            &t,
            &r,
            ParityStatus::Fail,
            "hash mismatch vs ref",
        );
    }
    make_row(
        "account_tx_api_v2",
        &t,
        &r,
        ParityStatus::Pass,
        "tx_json, hash, close_time_iso exact match",
    )
}

async fn test_account_tx_binary(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let req = json!({
        "command": "account_tx",
        "account": AMM_ACCOUNT,
        "ledger_index_max": HIST_LEDGER,
        "limit": 3,
        "binary": true
    });
    let (t, r) = call_both(target, ref_c, &req).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("account_tx_binary", &t, &r, st, note);
    }
    let ttxs = json_result(&t)
        .get("transactions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let rtxs = json_result(&r)
        .get("transactions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if ttxs.len() != 3 {
        return make_row(
            "account_tx_binary",
            &t,
            &r,
            ParityStatus::Fail,
            format!("expected 3 txs, got {}", ttxs.len()),
        );
    }
    if !ttxs.iter().all(|x| is_hex(x.get("tx_blob"), None)) {
        return make_row(
            "account_tx_binary",
            &t,
            &r,
            ParityStatus::Fail,
            "missing or non-hex tx_blob",
        );
    }
    let t_blobs: Vec<Option<&str>> = ttxs
        .iter()
        .map(|x| x.get("tx_blob").and_then(Value::as_str))
        .collect();
    let r_blobs: Vec<Option<&str>> = rtxs
        .iter()
        .map(|x| x.get("tx_blob").and_then(Value::as_str))
        .collect();
    if t_blobs != r_blobs {
        return make_row(
            "account_tx_binary",
            &t,
            &r,
            ParityStatus::Fail,
            "tx_blob mismatch vs ref",
        );
    }
    make_row(
        "account_tx_binary",
        &t,
        &r,
        ParityStatus::Pass,
        "3 tx_blob hex payloads exact match",
    )
}

async fn test_account_tx_sentinels(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let req = json!({
        "command": "account_tx",
        "account": AMM_ACCOUNT,
        "ledger_index_min": -1,
        "ledger_index_max": -1,
        "limit": 5
    });
    let (t, r) = call_both(target, ref_c, &req).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("account_tx_sentinels", &t, &r, st, note);
    }
    let ttxs = json_result(&t)
        .get("transactions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let rtxs = json_result(&r)
        .get("transactions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if ttxs.len() != 5 {
        return make_row(
            "account_tx_sentinels",
            &t,
            &r,
            ParityStatus::Fail,
            format!("expected 5 txs, got {}", ttxs.len()),
        );
    }
    let keys: Vec<(u64, u64)> = ttxs.iter().map(tx_sort_key).collect();
    if !is_sorted_desc(&keys) {
        return make_row(
            "account_tx_sentinels",
            &t,
            &r,
            ParityStatus::Fail,
            "not in descending order",
        );
    }
    let t_hashes: HashSet<String> = ttxs.iter().filter_map(tx_hash).collect();
    let r_hashes: HashSet<String> = rtxs.iter().filter_map(tx_hash).collect();
    let overlap = t_hashes.intersection(&r_hashes).count();
    make_row(
        "account_tx_sentinels",
        &t,
        &r,
        ParityStatus::Pass,
        format!("5 txs desc, overlap={overlap}/5"),
    )
}

async fn test_gateway_balances(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let req = json!({
        "command": "gateway_balances",
        "account": BITSTAMP_ISSUER,
        "ledger_index": "validated"
    });
    let (t, r) = call_both(target, ref_c, &req).await;
    if let Some((st, note)) = check_transport_and_success(&t, &r) {
        return make_row("gateway_balances", &t, &r, st, note);
    }
    let to = json_result(&t)
        .get("obligations")
        .and_then(Value::as_object);
    let ro = json_result(&r)
        .get("obligations")
        .and_then(Value::as_object);
    let Some(to) = to.filter(|m| !m.is_empty()) else {
        return make_row(
            "gateway_balances",
            &t,
            &r,
            ParityStatus::Fail,
            "missing obligations dict",
        );
    };
    if let Some(ro) = ro {
        let t_keys: HashSet<&String> = to.keys().collect();
        let r_keys: HashSet<&String> = ro.keys().collect();
        if t_keys != r_keys {
            return make_row(
                "gateway_balances",
                &t,
                &r,
                ParityStatus::Warn,
                format!("currency keys diff target={} ref={}", to.len(), ro.len()),
            );
        }
    }
    make_row(
        "gateway_balances",
        &t,
        &r,
        ParityStatus::Pass,
        format!("{} currencies match", to.len()),
    )
}

async fn test_subscribe_unsubscribe(target: &mut WsClient, ref_c: &mut WsClient) -> ParityRow {
    let sub_req = json!({"command": "subscribe", "streams": ["ledger"]});
    let unsub_req = json!({"command": "unsubscribe", "streams": ["ledger"]});

    let (t1, r1) = call_both(target, ref_c, &sub_req).await;
    if let Some((st, note)) = check_transport_and_success(&t1, &r1) {
        return make_row("subscribe_unsub", &t1, &r1, st, format!("sub: {note}"));
    }
    let tr1 = json_result(&t1);
    if tr1.get("ledger_index").is_none() || tr1.get("ledger_hash").is_none() {
        return make_row(
            "subscribe_unsub",
            &t1,
            &r1,
            ParityStatus::Fail,
            "sub ack missing ledger_index/hash",
        );
    }

    let push_wait = Duration::from_secs(6);
    let (t_push, r_push) = tokio::join!(
        target.wait_for_push("ledgerClosed", push_wait),
        ref_c.wait_for_push("ledgerClosed", push_wait)
    );

    let (t2, r2) = call_both(target, ref_c, &unsub_req).await;
    let tot_t = EndpointCall {
        resp: t2.resp.clone(),
        ms: t1.ms + t2.ms,
        nbytes: t1.nbytes + t2.nbytes,
        err: t2.err.clone(),
    };
    let tot_r = EndpointCall {
        resp: r2.resp.clone(),
        ms: r1.ms + r2.ms,
        nbytes: r1.nbytes + r2.nbytes,
        err: r2.err.clone(),
    };
    if let Some((st, note)) = check_transport_and_success(&t2, &r2) {
        return make_row(
            "subscribe_unsub",
            &tot_t,
            &tot_r,
            st,
            format!("unsub: {note}"),
        );
    }

    let Some(tp) = t_push else {
        return make_row(
            "subscribe_unsub",
            &tot_t,
            &tot_r,
            ParityStatus::Warn,
            "sub+unsub ok; no ledgerClosed push in 6s",
        );
    };
    let mut push_note = format!(
        "push #{}",
        tp.get("ledger_index")
            .map(Value::to_string)
            .unwrap_or_else(|| "?".to_string())
    );
    if let Some(rp) = r_push {
        push_note.push_str(&format!(
            " (ref #{})",
            rp.get("ledger_index")
                .map(Value::to_string)
                .unwrap_or_else(|| "?".to_string())
        ));
    }
    make_row(
        "subscribe_unsub",
        &tot_t,
        &tot_r,
        ParityStatus::Pass,
        format!("sub+unsub ok, {push_note}"),
    )
}

async fn test_error_parity(
    name: &str,
    req: &Value,
    expected_error: &str,
    target: &mut WsClient,
    ref_c: &mut WsClient,
) -> ParityRow {
    let (t, r) = call_both(target, ref_c, req).await;
    if let Some(e) = &t.err {
        return make_row(
            name,
            &t,
            &r,
            ParityStatus::Fail,
            format!("target transport err: {e}"),
        );
    }
    if let Some(e) = &r.err {
        return make_row(
            name,
            &t,
            &r,
            ParityStatus::Warn,
            format!("ref transport err: {e}"),
        );
    }
    let tr = t.resp.as_ref().unwrap_or(&Value::Null);
    let rr = r.resp.as_ref().unwrap_or(&Value::Null);
    let t_st = tr.get("status").and_then(Value::as_str);
    let r_st = rr.get("status").and_then(Value::as_str);
    let t_ec = tr.get("error").and_then(Value::as_str);
    let r_ec = rr.get("error").and_then(Value::as_str);
    if t_st != Some("error") || r_st != Some("error") {
        return make_row(
            name,
            &t,
            &r,
            ParityStatus::Fail,
            format!(
                "status target={} ref={}",
                t_st.unwrap_or("missing"),
                r_st.unwrap_or("missing")
            ),
        );
    }
    if t_ec != r_ec {
        return make_row(
            name,
            &t,
            &r,
            ParityStatus::Fail,
            format!(
                "error mismatch target={} ref={}",
                t_ec.unwrap_or("missing"),
                r_ec.unwrap_or("missing")
            ),
        );
    }
    let code = t_ec.unwrap_or("missing");
    if code != expected_error {
        return make_row(
            name,
            &t,
            &r,
            ParityStatus::Warn,
            format!("both returned '{code}' (expected '{expected_error}')"),
        );
    }
    make_row(
        name,
        &t,
        &r,
        ParityStatus::Pass,
        format!("error='{code}' exact match"),
    )
}

const ALL_TEST_NAMES: &[&str] = &[
    "fee",
    "server_info",
    "ledger_closed",
    "ledger_current",
    "ledger_validated",
    "ledger_hist_txs",
    "account_info_amm",
    "account_info_classic",
    "account_lines",
    "account_objects",
    "book_offers",
    "amm_info",
    "account_tx_tip_20",
    "account_tx_hist_p1+p2",
    "account_tx_hist_20",
    "account_tx_forward",
    "account_tx_api_v2",
    "account_tx_binary",
    "account_tx_sentinels",
    "gateway_balances",
    "subscribe_unsub",
    "err_actMalformed",
    "err_actNotFound",
    "err_unknownCmd",
];

async fn run_single_test(
    name: &str,
    unfunded_account: &str,
    target: &mut WsClient,
    ref_c: &mut WsClient,
) -> ParityRow {
    match name {
        "fee" => test_fee(target, ref_c).await,
        "server_info" => test_server_info(target, ref_c).await,
        "ledger_closed" => test_ledger_closed(target, ref_c).await,
        "ledger_current" => test_ledger_current(target, ref_c).await,
        "ledger_validated" => test_ledger_validated(target, ref_c).await,
        "ledger_hist_txs" => test_ledger_historical(target, ref_c).await,
        "account_info_amm" => test_account_info_amm(target, ref_c).await,
        "account_info_classic" => test_account_info_classic(target, ref_c).await,
        "account_lines" => test_account_lines(target, ref_c).await,
        "account_objects" => test_account_objects(target, ref_c).await,
        "book_offers" => test_book_offers(target, ref_c).await,
        "amm_info" => test_amm_info(target, ref_c).await,
        "account_tx_tip_20" => test_account_tx_tip_20(target, ref_c).await,
        "account_tx_hist_p1+p2" => test_account_tx_hist_paginated(target, ref_c).await,
        "account_tx_hist_20" => test_account_tx_hist_20(target, ref_c).await,
        "account_tx_forward" => test_account_tx_forward(target, ref_c).await,
        "account_tx_api_v2" => test_account_tx_api_v2(target, ref_c).await,
        "account_tx_binary" => test_account_tx_binary(target, ref_c).await,
        "account_tx_sentinels" => test_account_tx_sentinels(target, ref_c).await,
        "gateway_balances" => test_gateway_balances(target, ref_c).await,
        "subscribe_unsub" => test_subscribe_unsubscribe(target, ref_c).await,
        "err_actMalformed" => {
            test_error_parity(
                "err_actMalformed",
                &json!({"command": "account_info", "account": "notanaddress"}),
                "actMalformed",
                target,
                ref_c,
            )
            .await
        }
        "err_actNotFound" => {
            test_error_parity(
                "err_actNotFound",
                &json!({"command": "account_info", "account": unfunded_account}),
                "actNotFound",
                target,
                ref_c,
            )
            .await
        }
        "err_unknownCmd" => {
            test_error_parity(
                "err_unknownCmd",
                &json!({"command": "definitely_not_a_real_cmd"}),
                "unknownCmd",
                target,
                ref_c,
            )
            .await
        }
        other => unreachable!("unknown parity test: {other}"),
    }
}

/// Runs the XRPL WebSocket RPC differential parity suite according to `opts`,
/// prints either the aligned ASCII table or JSON report to stdout, and returns
/// the [`ParitySummary`].
pub async fn run_parity(opts: &ParityOptions) -> Result<ParitySummary, PitwallError> {
    // Validate URLs up front so bad CLI arguments fail fast.
    parse_ws_url(&opts.target).map_err(PitwallError::InvalidArg)?;
    parse_ws_url(&opts.reference).map_err(PitwallError::InvalidArg)?;

    let filter = opts.filter.as_deref().unwrap_or("");
    let selected: Vec<&str> = ALL_TEST_NAMES
        .iter()
        .copied()
        .filter(|name| filter.is_empty() || name.contains(filter))
        .collect();

    if selected.is_empty() {
        return Err(PitwallError::InvalidArg(format!(
            "no parity tests matched filter `{filter}`"
        )));
    }

    let timeout_dur = Duration::from_secs(opts.timeout_secs.max(1));
    let mut target = WsClient::new(&opts.target, timeout_dur);
    let mut ref_client = WsClient::new(&opts.reference, timeout_dur);

    // Pre-connect both sockets in parallel to minimize initial handshake latency.
    let (t_conn, r_conn) = tokio::join!(target.connect(), ref_client.connect());
    if let Err(e) = t_conn {
        eprintln!("Warning: initial target connect failed: {e}");
    }
    if let Err(e) = r_conn {
        eprintln!("Warning: initial ref connect failed: {e}");
    }

    let unfunded_account = make_unfunded_xrpl_address(b"xrpl-rpc-parity-unfunded-v1");
    let mut rows = Vec::with_capacity(selected.len());
    for name in selected {
        let row = run_single_test(name, &unfunded_account, &mut target, &mut ref_client).await;
        rows.push(row);
    }

    tokio::join!(target.close(), ref_client.close());

    let summary = ParitySummary::from_rows(rows);
    if opts.json_out {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        print!("{}", summary.render_table(&opts.target, &opts.reference));
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parsing_variants() {
        let u = parse_ws_url("wss://mesh.lukejudges.com/").unwrap();
        assert!(u.use_tls);
        assert_eq!(u.host, "mesh.lukejudges.com");
        assert_eq!(u.port, 443);
        assert_eq!(u.path_and_query, "/");
        assert_eq!(u.host_header, "mesh.lukejudges.com");

        let u2 = parse_ws_url("ws://127.0.0.1:6006/ws?foo=1").unwrap();
        assert!(!u2.use_tls);
        assert_eq!(u2.host, "127.0.0.1");
        assert_eq!(u2.port, 6006);
        assert_eq!(u2.path_and_query, "/ws?foo=1");
        assert_eq!(u2.host_header, "127.0.0.1:6006");

        let u3 = parse_ws_url("ws://[::1]:6006").unwrap();
        assert!(!u3.use_tls);
        assert_eq!(u3.host, "::1");
        assert_eq!(u3.port, 6006);
        assert_eq!(u3.path_and_query, "/");
        assert_eq!(u3.host_header, "[::1]:6006");

        let u4 = parse_ws_url("wss://example.com?token=abc").unwrap();
        assert_eq!(u4.path_and_query, "/?token=abc");
        assert_eq!(u4.port, 443);

        assert!(parse_ws_url("https://example.com").is_err());
        assert!(parse_ws_url("wss://").is_err());
        assert!(parse_ws_url("ws://host:notaport").is_err());
    }

    #[test]
    fn base64_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn deterministic_unfunded_address() {
        let addr = make_unfunded_xrpl_address(b"xrpl-rpc-parity-unfunded-v1");
        assert!(addr.starts_with('r'));
        assert!((25..=35).contains(&addr.len()));
        assert_eq!(
            addr,
            make_unfunded_xrpl_address(b"xrpl-rpc-parity-unfunded-v1")
        );
    }

    #[test]
    fn ws_frame_encode_short_medium_large_and_masking() {
        let mask = [0x12, 0x34, 0x56, 0x78];

        // Short (< 126)
        let short_payload = b"hello";
        let f_short = encode_ws_frame(0x1, short_payload, mask);
        assert_eq!(f_short[0], 0x81);
        assert_eq!(f_short[1], 0x80 | 5);
        assert_eq!(&f_short[2..6], &mask);
        let unmasked: Vec<u8> = f_short[6..]
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ mask[i & 3])
            .collect();
        assert_eq!(unmasked, short_payload);

        // Medium (126..=65535 -> 16-bit extended length)
        let med_payload = vec![0xAB; 300];
        let f_med = encode_ws_frame(0x1, &med_payload, mask);
        assert_eq!(f_med[0], 0x81);
        assert_eq!(f_med[1], 0x80 | 126);
        assert_eq!(u16::from_be_bytes([f_med[2], f_med[3]]), 300);
        assert_eq!(&f_med[4..8], &mask);
        assert_eq!(f_med.len(), 2 + 2 + 4 + 300);

        // Large (>= 65536 -> 64-bit extended length)
        let large_payload = vec![0xCD; 70_000];
        let f_large = encode_ws_frame(0x2, &large_payload, mask);
        assert_eq!(f_large[0], 0x82);
        assert_eq!(f_large[1], 0x80 | 127);
        let decoded_len = u64::from_be_bytes(f_large[2..10].try_into().unwrap());
        assert_eq!(decoded_len, 70_000);
        assert_eq!(&f_large[10..14], &mask);
        assert_eq!(f_large.len(), 2 + 8 + 4 + 70_000);
    }

    #[tokio::test]
    async fn ws_frame_decode_extended_fragmented_and_ping_pong() {
        let (mut client, mut server) = tokio::io::duplex(256 * 1024);

        let server_task = tokio::spawn(async move {
            // 1. Send a 16-bit extended frame (len = 500, unmasked server frame)
            let p1 = vec![b'A'; 500];
            let mut f1 = vec![0x81, 126];
            f1.extend_from_slice(&(p1.len() as u16).to_be_bytes());
            f1.extend_from_slice(&p1);
            server.write_all(&f1).await.unwrap();

            // 2. Send a fragmented message with an interleaved Ping
            // First fragment (FIN=0, opcode=0x1): "hello "
            let frag1 = b"hello ";
            let mut ff1 = vec![0x01, frag1.len() as u8];
            ff1.extend_from_slice(frag1);
            server.write_all(&ff1).await.unwrap();

            // Interleaved Ping (FIN=1, opcode=0x9): "ping!"
            let ping_body = b"ping!";
            let mut fping = vec![0x89, ping_body.len() as u8];
            fping.extend_from_slice(ping_body);
            server.write_all(&fping).await.unwrap();

            // Final continuation fragment (FIN=1, opcode=0x0): "world"
            let frag2 = b"world";
            let mut ff2 = vec![0x80, frag2.len() as u8];
            ff2.extend_from_slice(frag2);
            server.write_all(&ff2).await.unwrap();

            // 3. Send a 64-bit extended frame (len = 70_000)
            let p3 = vec![b'Z'; 70_000];
            let mut f3 = vec![0x82, 127];
            f3.extend_from_slice(&(p3.len() as u64).to_be_bytes());
            f3.extend_from_slice(&p3);
            server.write_all(&f3).await.unwrap();
            server.flush().await.unwrap();

            // Read back the masked Pong frame from client
            let mut pong_hdr = [0u8; 2];
            server.read_exact(&mut pong_hdr).await.unwrap();
            assert_eq!(pong_hdr[0], 0x8A); // FIN=1, opcode=Pong
            assert_eq!(pong_hdr[1] & 0x80, 0x80); // Masked
            let plen = (pong_hdr[1] & 0x7F) as usize;
            assert_eq!(plen, ping_body.len());
            let mut mk = [0u8; 4];
            server.read_exact(&mut mk).await.unwrap();
            let mut body = vec![0u8; plen];
            server.read_exact(&mut body).await.unwrap();
            for (i, b) in body.iter_mut().enumerate() {
                *b ^= mk[i & 3];
            }
            assert_eq!(&body, ping_body);
        });

        let mut buf = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);

        let m1 = recv_ws_message_on(&mut client, &mut buf, deadline)
            .await
            .unwrap();
        assert_eq!(m1.len(), 500);
        assert!(m1.iter().all(|&b| b == b'A'));

        let m2 = recv_ws_message_on(&mut client, &mut buf, deadline)
            .await
            .unwrap();
        assert_eq!(m2, b"hello world");

        let m3 = recv_ws_message_on(&mut client, &mut buf, deadline)
            .await
            .unwrap();
        assert_eq!(m3.len(), 70_000);
        assert!(m3.iter().all(|&b| b == b'Z'));

        server_task.await.unwrap();
    }

    #[test]
    fn parity_diff_helpers_and_table_rendering() {
        assert!(is_hex(Some(&json!("deadBEEF")), Some(8)));
        assert!(!is_hex(Some(&json!("deadBEEF")), Some(6)));
        assert!(!is_hex(Some(&json!("nothex!!")), None));
        assert!(!is_hex(Some(&json!("")), None));

        let v1_entry = json!({
            "tx": {"hash": "AAA", "ledger_index": 100},
            "meta": {"TransactionIndex": 4}
        });
        assert_eq!(tx_hash(&v1_entry).as_deref(), Some("AAA"));
        assert_eq!(tx_ledger_index(&v1_entry), Some(100));
        assert_eq!(tx_sort_key(&v1_entry), (100, 4));

        let v2_entry = json!({
            "hash": "BBB",
            "ledger_index": 200,
            "tx_json": {"Account": "rTest"},
            "meta": {"TransactionIndex": 7}
        });
        assert_eq!(tx_hash(&v2_entry).as_deref(), Some("BBB"));
        assert_eq!(tx_ledger_index(&v2_entry), Some(200));
        assert_eq!(tx_sort_key(&v2_entry), (200, 7));

        let ok_call = EndpointCall {
            resp: Some(json!({"status": "success", "result": {}})),
            ms: 12.3,
            nbytes: 512,
            err: None,
        };
        let err_call = EndpointCall {
            resp: None,
            ms: 5.0,
            nbytes: 0,
            err: Some("timeout".to_string()),
        };
        assert!(check_transport_and_success(&ok_call, &ok_call).is_none());
        assert_eq!(
            check_transport_and_success(&err_call, &ok_call).unwrap().0,
            ParityStatus::Fail
        );
        assert_eq!(
            check_transport_and_success(&ok_call, &err_call).unwrap().0,
            ParityStatus::Warn
        );

        let summary = ParitySummary::from_rows(vec![
            make_row("fee", &ok_call, &ok_call, ParityStatus::Pass, "base_fee=10"),
            make_row("err_test", &err_call, &ok_call, ParityStatus::Fail, "boom"),
        ]);
        assert_eq!(summary.pass, 1);
        assert_eq!(summary.warn, 0);
        assert_eq!(summary.fail, 1);

        let table = summary.render_table(DEFAULT_TARGET, DEFAULT_REF);
        assert!(table.contains("TEST_NAME"));
        assert!(table.contains("SUMMARY: 1 PASS / 0 WARN / 1 FAIL  (total 2)"));
        assert_eq!(ALL_TEST_NAMES.len(), 24);
    }
}
