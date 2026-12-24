//! Minimal, zero-dependency RFC 6455 TLS WebSocket client and multi-relay pool
//! for `challenger-light`.
//!
//! Connects to one or more untrusted `xrpl-light-relay` endpoints (`/ws`),
//! feeds incoming binary/JSON `VAL\0` validations, manifests, `LWR\0` ledger
//! headers, and `PRP\0` proposals straight into [`xrpl_light_core::LightVerifier`],
//! and multiplexes `proof_req` -> `proof_res` and `submit_tx` -> `submit_res`
//! over the same WebSocket so local JSON-RPC (`account_info`, `ledger_entry`,
//! `tx`, `ledger`, `server_info`, `submit`) works identically with 100% local
//! cryptographic verification.

use std::collections::HashMap;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use openssl::ssl::{SslConnector, SslMethod};
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};
use tokio_openssl::SslStream;
use tracing::{debug, info, warn};
use xrpl_crypto::Hash256;
use xrpl_overlay::{TMLedgerMapType, TMProofPathResponse, TMReplyError};

use crate::ClientState;

pub const DEFAULT_MAINNET_RELAY: &str = "https://light.lukejudges.com";
pub const DEFAULT_MAINNET_RELAYS: &[&str] = &[
    "https://light.lukejudges.com",
    "https://light2.lukejudges.com",
];
pub const MAX_WS_FRAME_BYTES: usize = 4 * 1024 * 1024; // 4 MiB

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const WS_ORIGIN: &str = "https://light.lukejudges.com";
const MAX_HANDSHAKE_BYTES: usize = 16 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const READ_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const PING_INTERVAL: Duration = Duration::from_secs(25);
const SUBMIT_TIMEOUT: Duration = Duration::from_secs(10);

const BIN_TAG_VALIDATION: u8 = 0x01;
const BIN_TAG_MANIFEST: u8 = 0x02;
const BIN_TAG_LEDGER_HEADER: u8 = 0x03;
const BIN_TAG_PROPOSAL: u8 = 0x04;

pub const OPCODE_CONTINUATION: u8 = 0x0;
pub const OPCODE_TEXT: u8 = 0x1;
pub const OPCODE_BINARY: u8 = 0x2;
pub const OPCODE_CLOSE: u8 = 0x8;
pub const OPCODE_PING: u8 = 0x9;
pub const OPCODE_PONG: u8 = 0xA;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWsUrl {
    pub use_tls: bool,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub path: String,
}

/// Parse an `https://`, `wss://`, `http://`, or `ws://` relay URL.
///
/// If the path is empty or `/`, it defaults to `/ws` to match `xrpl-light-relay`.
pub fn parse_relay_ws_url(url: &str) -> Result<ParsedWsUrl, String> {
    let trimmed = url.trim();
    let (use_tls, default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("wss://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, 80u16, r)
    } else if let Some(r) = trimmed.strip_prefix("ws://") {
        (false, 80u16, r)
    } else {
        return Err(format!(
            "unsupported relay URL scheme (expected https://, wss://, http://, or ws://): {trimmed}"
        ));
    };

    let (host_port, raw_path) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'?' => (&rest[..idx], format!("/ws{}", &rest[idx..])),
        Some(idx) => {
            let p = &rest[idx..];
            if p == "/" {
                (&rest[..idx], "/ws".to_owned())
            } else if let Some(q) = p.strip_prefix("/?") {
                (&rest[..idx], format!("/ws?{q}"))
            } else {
                (&rest[..idx], p.to_owned())
            }
        }
        None => (rest, "/ws".to_owned()),
    };

    let (host, port, is_ipv6) = if let Some(after_open) = host_port.strip_prefix('[') {
        let Some(close) = after_open.find(']') else {
            return Err("unterminated IPv6 host literal".to_owned());
        };
        let host = &after_open[..close];
        let tail = &after_open[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().map_err(|e| format!("bad port: {e}"))?
        } else {
            return Err("invalid characters after IPv6 host".to_owned());
        };
        (host, port, true)
    } else {
        match host_port.rsplit_once(':') {
            Some((h, p)) => (
                h,
                p.parse::<u16>().map_err(|e| format!("bad port: {e}"))?,
                false,
            ),
            None => (host_port, default_port, false),
        }
    };

    if host.is_empty() || host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!("invalid relay host '{host}'"));
    }
    if !raw_path.starts_with('/') || raw_path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!("invalid relay path '{raw_path}'"));
    }

    let host_header = match (is_ipv6, port == default_port) {
        (true, true) => format!("[{host}]"),
        (true, false) => format!("[{host}]:{port}"),
        (false, true) => host.to_owned(),
        (false, false) => format!("{host}:{port}"),
    };

    Ok(ParsedWsUrl {
        use_tls,
        host: host.to_owned(),
        port,
        host_header,
        path: raw_path,
    })
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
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
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn expected_ws_accept(sec_key: &str) -> String {
    let mut buf = Vec::with_capacity(sec_key.len() + WS_GUID.len());
    buf.extend_from_slice(sec_key.as_bytes());
    buf.extend_from_slice(WS_GUID.as_bytes());
    let digest = openssl::sha::sha1(&buf);
    base64_encode(&digest)
}

/// Encode a single FIN=1, MASK=1 client-to-server RFC 6455 frame using a caller-supplied mask.
pub fn encode_client_frame_with_mask(opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let len = payload.len();
    let header_len = 2
        + if len < 126 {
            0
        } else if len <= 65_535 {
            2
        } else {
            8
        }
        + 4;
    let mut out = Vec::with_capacity(header_len + len);
    out.push(0x80 | (opcode & 0x0f));
    if len < 126 {
        out.push(0x80 | (len as u8));
    } else if len <= 65_535 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[i & 3]);
    }
    out
}

/// Encode a single FIN=1, MASK=1 client-to-server RFC 6455 frame with a cryptographic random mask.
pub fn encode_client_frame(opcode: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut mask = [0u8; 4];
    openssl::rand::rand_bytes(&mut mask)
        .map_err(|e| format!("CSPRNG failure generating WebSocket masking key: {e}"))?;
    Ok(encode_client_frame_with_mask(opcode, payload, mask))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawFrame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
}

pub struct WsFrameReader<R> {
    reader: R,
    leftover: Vec<u8>,
    pos: usize,
    frag_opcode: Option<u8>,
    frag_buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> WsFrameReader<R> {
    pub fn new(reader: R, leftover: Vec<u8>) -> Self {
        Self {
            reader,
            leftover,
            pos: 0,
            frag_opcode: None,
            frag_buf: Vec::new(),
        }
    }

    async fn read_exact(&mut self, dst: &mut [u8]) -> Result<(), String> {
        let mut offset = 0;
        if self.pos < self.leftover.len() {
            let avail = self.leftover.len() - self.pos;
            let take = avail.min(dst.len());
            dst[..take].copy_from_slice(&self.leftover[self.pos..self.pos + take]);
            self.pos += take;
            offset += take;
            if self.pos == self.leftover.len() {
                self.leftover.clear();
                self.pos = 0;
            }
        }
        if offset < dst.len() {
            self.reader
                .read_exact(&mut dst[offset..])
                .await
                .map_err(|e| format!("ws read: {e}"))?;
        }
        Ok(())
    }

    async fn read_raw_frame(&mut self) -> Result<RawFrame, String> {
        let mut hdr = [0u8; 2];
        self.read_exact(&mut hdr).await?;
        let fin = (hdr[0] & 0x80) != 0;
        let opcode = hdr[0] & 0x0f;
        let masked = (hdr[1] & 0x80) != 0;
        let len_code = hdr[1] & 0x7f;

        let payload_len: usize = match len_code {
            0..=125 => usize::from(len_code),
            126 => {
                let mut ext = [0u8; 2];
                self.read_exact(&mut ext).await?;
                usize::from(u16::from_be_bytes(ext))
            }
            127..=u8::MAX => {
                let mut ext = [0u8; 8];
                self.read_exact(&mut ext).await?;
                let raw_len = u64::from_be_bytes(ext);
                if raw_len > MAX_WS_FRAME_BYTES as u64 {
                    return Err(format!(
                        "ws frame length {raw_len} exceeds {MAX_WS_FRAME_BYTES} byte limit"
                    ));
                }
                raw_len as usize
            }
        };

        if payload_len > MAX_WS_FRAME_BYTES {
            return Err(format!(
                "ws frame length {payload_len} exceeds {MAX_WS_FRAME_BYTES} byte limit"
            ));
        }

        let mask_key = if masked {
            let mut m = [0u8; 4];
            self.read_exact(&mut m).await?;
            Some(m)
        } else {
            None
        };

        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            self.read_exact(&mut payload).await?;
        }
        if let Some(m) = mask_key {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i & 3];
            }
        }

        Ok(RawFrame {
            fin,
            opcode,
            payload,
        })
    }

    /// Read one complete RFC 6455 message, reassembling fragmented data frames
    /// up to [`MAX_WS_FRAME_BYTES`] and returning interleaved control frames immediately.
    pub async fn read_message(&mut self) -> Result<WsMessage, String> {
        loop {
            let frame = self.read_raw_frame().await?;
            match frame.opcode {
                OPCODE_PING => return Ok(WsMessage::Ping(frame.payload)),
                OPCODE_PONG => return Ok(WsMessage::Pong(frame.payload)),
                OPCODE_CLOSE => return Ok(WsMessage::Close),
                OPCODE_TEXT | OPCODE_BINARY => {
                    if self.frag_opcode.is_some() {
                        return Err("unexpected new data frame while fragmented message in progress".to_owned());
                    }
                    if frame.fin {
                        return finish_data_message(frame.opcode, frame.payload);
                    }
                    self.frag_opcode = Some(frame.opcode);
                    self.frag_buf = frame.payload;
                }
                OPCODE_CONTINUATION => {
                    let Some(op) = self.frag_opcode else {
                        return Err("unexpected continuation frame without initial frame".to_owned());
                    };
                    if self.frag_buf.len().saturating_add(frame.payload.len()) > MAX_WS_FRAME_BYTES
                    {
                        self.frag_opcode = None;
                        self.frag_buf.clear();
                        return Err(format!(
                            "fragmented ws message exceeds {MAX_WS_FRAME_BYTES} byte limit"
                        ));
                    }
                    self.frag_buf.extend_from_slice(&frame.payload);
                    if frame.fin {
                        self.frag_opcode = None;
                        let payload = std::mem::take(&mut self.frag_buf);
                        return finish_data_message(op, payload);
                    }
                }
                other => return Err(format!("unsupported ws opcode 0x{other:x}")),
            }
        }
    }
}

fn finish_data_message(opcode: u8, payload: Vec<u8>) -> Result<WsMessage, String> {
    match opcode {
        OPCODE_TEXT => {
            let s = String::from_utf8(payload).map_err(|e| format!("invalid utf-8 text frame: {e}"))?;
            Ok(WsMessage::Text(s))
        }
        OPCODE_BINARY => Ok(WsMessage::Binary(payload)),
        _ => Err(format!("unexpected data opcode 0x{opcode:x}")),
    }
}

enum WsStream {
    Tls(Box<SslStream<TcpStream>>),
    Plain(TcpStream),
}

impl AsyncRead for WsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

async fn connect_tls(tcp: TcpStream, host: &str) -> Result<SslStream<TcpStream>, String> {
    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| format!("SSL builder error: {e}"))?;
    let mut loaded_ca = false;
    for ca_path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        if Path::new(ca_path).exists() && builder.set_ca_file(ca_path).is_ok() {
            loaded_ca = true;
            break;
        }
    }
    if !loaded_ca {
        let _ = builder.set_default_verify_paths();
    }
    let ssl = builder
        .build()
        .configure()
        .map_err(|e| format!("SSL configure error: {e}"))?
        .into_ssl(host)
        .map_err(|e| format!("SSL SNI error: {e}"))?;

    let mut stream = SslStream::new(ssl, tcp).map_err(|e| format!("SslStream init error: {e}"))?;
    Pin::new(&mut stream)
        .connect()
        .await
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    Ok(stream)
}

async fn connect_websocket(parsed: &ParsedWsUrl) -> Result<(WsStream, Vec<u8>), String> {
    tokio::time::timeout(CONNECT_TIMEOUT, async {
        let tcp = TcpStream::connect((parsed.host.as_str(), parsed.port))
            .await
            .map_err(|e| format!("TCP connect failed: {e}"))?;
        let _ = tcp.set_nodelay(true);

        let mut stream = if parsed.use_tls {
            WsStream::Tls(Box::new(connect_tls(tcp, &parsed.host).await?))
        } else {
            WsStream::Plain(tcp)
        };

        let mut key_raw = [0u8; 16];
        openssl::rand::rand_bytes(&mut key_raw)
            .map_err(|e| format!("random key failed: {e}"))?;
        let sec_key = base64_encode(&key_raw);
        let expected_accept = expected_ws_accept(&sec_key);

        let req = format!(
            "GET {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Origin: {}\r\n\
             User-Agent: challenger-light/{}\r\n\
             \r\n",
            parsed.path,
            parsed.host_header,
            sec_key,
            WS_ORIGIN,
            env!("CARGO_PKG_VERSION"),
        );

        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("WS handshake write failed: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("WS handshake flush failed: {e}"))?;

        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("WS handshake read failed: {e}"))?;
            if n == 0 {
                return Err("EOF during WS handshake".to_owned());
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if buf.len() > MAX_HANDSHAKE_BYTES {
                return Err("WS handshake headers exceed 16 KiB limit".to_owned());
            }
        };

        let head = std::str::from_utf8(&buf[..header_end])
            .map_err(|e| format!("non-UTF8 WS handshake response: {e}"))?;
        let status_line = head.lines().next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if status != 101 {
            return Err(format!("WS upgrade rejected: {status_line}"));
        }

        let accept_ok = head.lines().skip(1).any(|line| {
            let Some((k, v)) = line.split_once(':') else {
                return false;
            };
            k.trim().eq_ignore_ascii_case("sec-websocket-accept")
                && v.trim() == expected_accept
        });
        if !accept_ok {
            return Err("invalid or missing Sec-WebSocket-Accept header".to_owned());
        }

        let leftover = buf[header_end + 4..].to_vec();
        Ok((stream, leftover))
    })
    .await
    .map_err(|_| "WS connect timeout".to_owned())?
}

#[derive(Debug, Clone)]
pub struct RelaySubmitResult {
    pub peers_sent: usize,
    pub error: Option<String>,
}

/// Shared multi-relay connection pool attached to [`ClientState`].
pub struct RelayPool {
    connected: AtomicUsize,
    fallback_active: AtomicBool,
    next_conn_id: AtomicUsize,
    next_req_id: AtomicU64,
    rr: AtomicUsize,
    senders: RwLock<Vec<(usize, mpsc::Sender<Vec<u8>>)>>,
    pending_submits: Mutex<HashMap<String, oneshot::Sender<RelaySubmitResult>>>,
}

impl RelayPool {
    pub fn new() -> Self {
        Self {
            connected: AtomicUsize::new(0),
            fallback_active: AtomicBool::new(false),
            next_conn_id: AtomicUsize::new(1),
            next_req_id: AtomicU64::new(1),
            rr: AtomicUsize::new(0),
            senders: RwLock::new(Vec::new()),
            pending_submits: Mutex::new(HashMap::new()),
        }
    }

    pub fn connected_count(&self) -> usize {
        self.connected.load(Ordering::Relaxed)
    }

    pub fn is_fallback_active(&self) -> bool {
        self.fallback_active.load(Ordering::Relaxed)
    }

    pub fn mark_fallback_active(&self) {
        self.fallback_active.store(true, Ordering::Relaxed);
    }

    async fn register(&self, tx: mpsc::Sender<Vec<u8>>) -> usize {
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        self.senders.write().await.push((id, tx));
        self.connected.fetch_add(1, Ordering::Relaxed);
        id
    }

    async fn unregister(&self, id: usize) {
        let mut guard = self.senders.write().await;
        let before = guard.len();
        guard.retain(|(cid, _)| *cid != id);
        if guard.len() < before {
            self.connected.fetch_sub(1, Ordering::Relaxed);
        }
    }

    async fn send_json_text(&self, json_text: &str) -> Result<(), String> {
        let senders: Vec<mpsc::Sender<Vec<u8>>> = {
            let guard = self.senders.read().await;
            if guard.is_empty() {
                return Err("no connected relays".to_owned());
            }
            guard.iter().map(|(_, tx)| tx.clone()).collect()
        };

        let frame = encode_client_frame(OPCODE_TEXT, json_text.as_bytes())?;
        let start = self.rr.fetch_add(1, Ordering::Relaxed) % senders.len();
        for offset in 0..senders.len() {
            let tx = &senders[(start + offset) % senders.len()];
            if tx.send(frame.clone()).await.is_ok() {
                return Ok(());
            }
        }
        Err("failed to queue request to any connected relay".to_owned())
    }

    pub async fn send_proof_req(
        &self,
        ledger_hash: [u8; 32],
        key: [u8; 32],
        map_type: TMLedgerMapType,
    ) -> Result<(), String> {
        let id = format!("p{}", self.next_req_id.fetch_add(1, Ordering::Relaxed));
        let map_str = match map_type {
            TMLedgerMapType::LmAccountState => "state",
            TMLedgerMapType::LmTransaction => "tx",
        };
        let payload = json!({
            "type": "proof_req",
            "id": id,
            "ledger_hash": hex::encode(ledger_hash),
            "key": hex::encode(key),
            "map_type": map_str,
        })
        .to_string();
        self.send_json_text(&payload).await
    }

    pub async fn submit_tx(&self, tx_blob_hex: &str) -> Result<RelaySubmitResult, String> {
        let id = format!("s{}", self.next_req_id.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = oneshot::channel();
        self.pending_submits.lock().await.insert(id.clone(), tx);

        let payload = json!({
            "type": "submit_tx",
            "id": id,
            "tx_blob": tx_blob_hex,
        })
        .to_string();

        if let Err(e) = self.send_json_text(&payload).await {
            self.pending_submits.lock().await.remove(&id);
            return Err(e);
        }

        match tokio::time::timeout(SUBMIT_TIMEOUT, rx).await {
            Ok(Ok(res)) => Ok(res),
            Ok(Err(_)) => Err("relay submit request cancelled".to_owned()),
            Err(_) => {
                self.pending_submits.lock().await.remove(&id);
                Err("timed out waiting for relay submit_res".to_owned())
            }
        }
    }
}

/// Spawn one resilient WebSocket worker task per configured relay URL.
pub fn spawn_relay_workers(state: Arc<ClientState>, urls: Vec<String>) {
    for url in urls {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            run_relay_worker(st, url).await;
        });
    }
}

async fn run_relay_worker(state: Arc<ClientState>, url: String) {
    let parsed = match parse_relay_ws_url(&url) {
        Ok(p) => p,
        Err(e) => {
            warn!(url = %url, error = %e, "invalid relay URL; worker exiting");
            return;
        }
    };

    let mut backoff_secs: u64 = 1;
    let mut first_quorum_logged = false;

    loop {
        info!(url = %url, host = %parsed.host, path = %parsed.path, "connecting to zero-trust XRPL relay");
        let connected_at = Instant::now();
        match connect_websocket(&parsed).await {
            Ok((stream, leftover)) => {
                info!(url = %url, "connected to XRPL relay WebSocket");
                let (read_half, mut write_half) = tokio::io::split(stream);
                let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<u8>>(64);
                let conn_id = state.relay.register(frame_tx.clone()).await;

                let writer_task = tokio::spawn(async move {
                    let mut ping_tick = tokio::time::interval(PING_INTERVAL);
                    ping_tick.tick().await;
                    loop {
                        tokio::select! {
                            maybe_frame = frame_rx.recv() => {
                                let Some(frame) = maybe_frame else { break };
                                let res = tokio::time::timeout(WRITE_TIMEOUT, async {
                                    write_half.write_all(&frame).await?;
                                    write_half.flush().await
                                }).await;
                                if res.map_or(true, |r| r.is_err()) {
                                    break;
                                }
                            }
                            _ = ping_tick.tick() => {
                                let ping = match encode_client_frame(OPCODE_PING, b"cl") {
                                    Ok(frame) => frame,
                                    Err(e) => {
                                        warn!(error = %e, "failed to encode WebSocket ping frame");
                                        break;
                                    }
                                };
                                let res = tokio::time::timeout(WRITE_TIMEOUT, async {
                                    write_half.write_all(&ping).await?;
                                    write_half.flush().await
                                }).await;
                                if res.map_or(true, |r| r.is_err()) {
                                    break;
                                }
                            }
                        }
                    }
                });

                let mut reader = WsFrameReader::new(read_half, leftover);
                loop {
                    let next = tokio::time::timeout(READ_IDLE_TIMEOUT, reader.read_message()).await;
                    match next {
                        Ok(Ok(WsMessage::Binary(data))) => {
                            handle_binary_frame(&state, &data, &mut first_quorum_logged).await;
                        }
                        Ok(Ok(WsMessage::Text(text))) => {
                            handle_text_frame(&state, &url, &text, &mut first_quorum_logged).await;
                        }
                        Ok(Ok(WsMessage::Ping(payload))) => {
                            match encode_client_frame(OPCODE_PONG, &payload) {
                                Ok(pong) => {
                                    let _ = frame_tx.try_send(pong);
                                }
                                Err(e) => {
                                    warn!(url = %url, error = %e, "failed to encode WebSocket pong frame");
                                    break;
                                }
                            }
                        }
                        Ok(Ok(WsMessage::Pong(_))) => {}
                        Ok(Ok(WsMessage::Close)) => {
                            info!(url = %url, "relay closed WebSocket connection");
                            break;
                        }
                        Ok(Err(e)) => {
                            warn!(url = %url, error = %e, "relay WebSocket read error");
                            break;
                        }
                        Err(_) => {
                            warn!(url = %url, "relay WebSocket idle timeout");
                            break;
                        }
                    }
                }

                state.relay.unregister(conn_id).await;
                drop(frame_tx);
                writer_task.abort();

                if connected_at.elapsed() >= Duration::from_secs(10) {
                    backoff_secs = 1;
                }
            }
            Err(e) => {
                warn!(url = %url, error = %e, retry_secs = backoff_secs, "relay WebSocket connect failed");
            }
        }

        tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
        backoff_secs = (backoff_secs * 2).min(30);
    }
}

async fn handle_binary_frame(state: &Arc<ClientState>, data: &[u8], first_quorum_logged: &mut bool) {
    let Some((&tag, payload)) = data.split_first() else {
        return;
    };
    match tag {
        BIN_TAG_VALIDATION => {
            let res = state
                .verifier
                .write()
                .await
                .verify_validation_bytes(payload);
            if let Ok(vr) = res {
                if vr.quorum_met && !*first_quorum_logged {
                    *first_quorum_logged = true;
                    info!(
                        ledger_seq = vr.ledger_seq,
                        quorum = format!("{}/{}", vr.quorum_count, vr.quorum_required),
                        rpc_url = %format!("http://{}", state.config.rpc_listen),
                        "80% UNL quorum reached via relay — ready for zero-trust JSON-RPC queries"
                    );
                }
            }
        }
        BIN_TAG_MANIFEST => {
            state.verifier.write().await.ingest_manifest_bytes(payload);
        }
        BIN_TAG_LEDGER_HEADER => {
            let _ = state
                .verifier
                .write()
                .await
                .verify_ledger_header_bytes(payload);
        }
        BIN_TAG_PROPOSAL => {
            let _ = state.verifier.write().await.verify_proposal_bytes(payload);
        }
        _ => {}
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum RelayServerMsg {
    Hello {
        network: String,
        #[serde(default)]
        peers: usize,
        #[serde(default)]
        active_clients: usize,
        #[serde(default)]
        latest_ledger_seq: Option<u32>,
    },
    Clients {
        #[serde(default)]
        active: usize,
    },
    Peers {
        #[serde(default)]
        count: usize,
    },
    ProofRes {
        ledger_hash: String,
        key: String,
        #[serde(default = "default_map_type")]
        map_type: String,
        #[serde(default)]
        ledger_header_hex: Option<String>,
        #[serde(default)]
        path_hex: Vec<String>,
        #[serde(default)]
        error: Option<String>,
    },
    SubmitRes {
        id: String,
        #[serde(default)]
        peers_sent: usize,
        #[serde(default)]
        error: Option<String>,
    },
    Validation {
        #[serde(alias = "data", alias = "hex")]
        payload_hex: String,
    },
    Header {
        #[serde(alias = "data", alias = "hex")]
        payload_hex: String,
    },
    Proposal {
        #[serde(alias = "data", alias = "hex")]
        payload_hex: String,
    },
    Error {
        message: String,
    },
    #[serde(other)]
    Unknown,
}

fn default_map_type() -> String {
    "state".to_owned()
}

fn map_relay_error(err: &str) -> TMReplyError {
    let lower = err.to_ascii_lowercase();
    if lower.contains("noledger") || lower.contains("no_ledger") || lower.contains("no ledger") {
        TMReplyError::ReNoLedger
    } else if lower.contains("nonode") || lower.contains("no_node") || lower.contains("no node") {
        TMReplyError::ReNoNode
    } else {
        TMReplyError::ReBadRequest
    }
}

async fn handle_text_frame(
    state: &Arc<ClientState>,
    url: &str,
    text: &str,
    first_quorum_logged: &mut bool,
) {
    let Ok(msg) = serde_json::from_str::<RelayServerMsg>(text) else {
        debug!(url = %url, "ignoring unparseable relay JSON frame");
        return;
    };

    match msg {
        RelayServerMsg::Hello {
            network,
            peers,
            active_clients,
            latest_ledger_seq,
        } => {
            info!(
                url = %url,
                network = %network,
                relay_peers = peers,
                active_clients,
                latest_ledger_seq = ?latest_ledger_seq,
                "relay handshake complete"
            );
        }
        RelayServerMsg::Clients { active } => {
            debug!(url = %url, active_clients = active, "relay client count update");
        }
        RelayServerMsg::Peers { count } => {
            debug!(url = %url, relay_peers = count, "relay upstream peer count update");
        }
        RelayServerMsg::ProofRes {
            ledger_hash,
            key,
            map_type,
            ledger_header_hex,
            path_hex,
            error,
        } => {
            let Ok(lh_bytes) = hex::decode(ledger_hash.trim()) else {
                return;
            };
            let Ok(lh_arr): Result<[u8; 32], _> = lh_bytes.try_into() else {
                return;
            };
            let Ok(key_bytes) = hex::decode(key.trim()) else {
                return;
            };
            let Ok(key_arr): Result<[u8; 32], _> = key_bytes.try_into() else {
                return;
            };
            let mt = match map_type.as_str() {
                "state" => TMLedgerMapType::LmAccountState,
                "tx" | "transaction" => TMLedgerMapType::LmTransaction,
                _ => return,
            };

            let ledger_header = ledger_header_hex.and_then(|h| hex::decode(h.trim()).ok());
            let mut path = Vec::with_capacity(path_hex.len());
            let mut total_bytes = ledger_header.as_ref().map_or(0, Vec::len);
            for h in path_hex {
                let Ok(node) = hex::decode(h.trim()) else {
                    return;
                };
                total_bytes = total_bytes.saturating_add(node.len());
                if path.len() >= 64 || total_bytes > 256 * 1024 {
                    return;
                }
                path.push(node);
            }

            let proof_key = (Hash256(lh_arr), Hash256(key_arr), mt);
            let resp = TMProofPathResponse {
                key: Hash256(key_arr),
                ledger_hash: Hash256(lh_arr),
                map_type: mt,
                ledger_header,
                path,
                error: error.as_deref().map(map_relay_error),
            };

            if let Some(waiters) = state.pending_proofs.lock().await.remove(&proof_key) {
                for tx in waiters {
                    let _ = tx.send(resp.clone());
                }
            }
        }
        RelayServerMsg::SubmitRes {
            id,
            peers_sent,
            error,
        } => {
            if let Some(tx) = state.relay.pending_submits.lock().await.remove(&id) {
                let _ = tx.send(RelaySubmitResult { peers_sent, error });
            }
        }
        RelayServerMsg::Validation { payload_hex } => {
            if let Ok(raw) = hex::decode(payload_hex.trim()) {
                let mut framed = Vec::with_capacity(1 + raw.len());
                framed.push(BIN_TAG_VALIDATION);
                framed.extend_from_slice(&raw);
                handle_binary_frame(state, &framed, first_quorum_logged).await;
            }
        }
        RelayServerMsg::Header { payload_hex } => {
            if let Ok(raw) = hex::decode(payload_hex.trim()) {
                let mut framed = Vec::with_capacity(1 + raw.len());
                framed.push(BIN_TAG_LEDGER_HEADER);
                framed.extend_from_slice(&raw);
                handle_binary_frame(state, &framed, first_quorum_logged).await;
            }
        }
        RelayServerMsg::Proposal { payload_hex } => {
            if let Ok(raw) = hex::decode(payload_hex.trim()) {
                let mut framed = Vec::with_capacity(1 + raw.len());
                framed.push(BIN_TAG_PROPOSAL);
                framed.extend_from_slice(&raw);
                handle_binary_frame(state, &framed, first_quorum_logged).await;
            }
        }
        RelayServerMsg::Error { message } => {
            warn!(url = %url, message = %message, "relay returned error");
        }
        RelayServerMsg::Unknown => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_relay_ws_url_handles_schemes_paths_ports_and_ipv6() {
        let u1 = parse_relay_ws_url("https://light.lukejudges.com").unwrap();
        assert!(u1.use_tls);
        assert_eq!(u1.host, "light.lukejudges.com");
        assert_eq!(u1.port, 443);
        assert_eq!(u1.host_header, "light.lukejudges.com");
        assert_eq!(u1.path, "/ws");

        let u2 = parse_relay_ws_url("wss://relay.example.com:8443/custom").unwrap();
        assert!(u2.use_tls);
        assert_eq!(u2.host, "relay.example.com");
        assert_eq!(u2.port, 8443);
        assert_eq!(u2.host_header, "relay.example.com:8443");
        assert_eq!(u2.path, "/custom");

        let u3 = parse_relay_ws_url("http://127.0.0.1:8080/").unwrap();
        assert!(!u3.use_tls);
        assert_eq!(u3.host, "127.0.0.1");
        assert_eq!(u3.port, 8080);
        assert_eq!(u3.host_header, "127.0.0.1:8080");
        assert_eq!(u3.path, "/ws");

        let u4 = parse_relay_ws_url("ws://[::1]:9000/ws?v=2").unwrap();
        assert!(!u4.use_tls);
        assert_eq!(u4.host, "::1");
        assert_eq!(u4.port, 9000);
        assert_eq!(u4.host_header, "[::1]:9000");
        assert_eq!(u4.path, "/ws?v=2");

        assert!(parse_relay_ws_url("ftp://bad.example").is_err());
        assert!(parse_relay_ws_url("https://bad\r\nhost").is_err());
    }

    #[test]
    fn rfc6455_accept_key_matches_spec_vector() {
        // RFC 6455 Section 1.3 example vector
        assert_eq!(
            expected_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn rfc6455_frame_encode_and_decode_roundtrip_small_medium_large_and_fragmented() {
        // 1. Masked client frame -> reader decodes masked frame cleanly (small <126, medium 126..65535, large >65535)
        let small = b"hello world";
        let medium = vec![0x42u8; 1024];
        let large = vec![0x7au8; 70_000];

        let mut wire = Vec::new();
        wire.extend_from_slice(&encode_client_frame_with_mask(
            OPCODE_TEXT,
            small,
            [0x12, 0x34, 0x56, 0x78],
        ));
        wire.extend_from_slice(&encode_client_frame_with_mask(
            OPCODE_BINARY,
            &medium,
            [0xaa, 0xbb, 0xcc, 0xdd],
        ));
        wire.extend_from_slice(&encode_client_frame_with_mask(
            OPCODE_BINARY,
            &large,
            [0x01, 0x02, 0x03, 0x04],
        ));

        // Unmasked fragmented text message with an interleaved Ping control frame
        wire.extend_from_slice(&[0x01, 0x03, b'f', b'o', b'o']); // FIN=0 TEXT "foo"
        wire.extend_from_slice(&[0x89, 0x02, b'h', b'i']); // FIN=1 PING "hi"
        wire.extend_from_slice(&[0x80, 0x03, b'b', b'a', b'r']); // FIN=1 CONT "bar"

        // Feed first 10 bytes as leftover and the rest via async cursor to exercise leftover buffer handling
        let leftover = wire[..10].to_vec();
        let rest = wire[10..].to_vec();
        let mut reader = WsFrameReader::new(std::io::Cursor::new(rest), leftover);

        assert_eq!(
            reader.read_message().await.unwrap(),
            WsMessage::Text("hello world".to_owned())
        );
        assert_eq!(reader.read_message().await.unwrap(), WsMessage::Binary(medium));
        assert_eq!(reader.read_message().await.unwrap(), WsMessage::Binary(large));
        assert_eq!(reader.read_message().await.unwrap(), WsMessage::Ping(b"hi".to_vec()));
        assert_eq!(
            reader.read_message().await.unwrap(),
            WsMessage::Text("foobar".to_owned())
        );
    }
}
