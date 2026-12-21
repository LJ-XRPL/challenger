//! Minimal zero-external-HTTP-dependency async JSON-RPC client for `rippled`
//! (`http://` and `https://` over `tokio` + `tokio-openssl`).

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use openssl::ssl::{SslConnector, SslMethod};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_openssl::SslStream;
use xrpl_crypto::Hash256;

use crate::error::PitwallError;

/// Validated ledger header + binary transactions fetched from `rippled`.
#[derive(Debug, Clone)]
pub struct RippledLedger {
    /// Ledger sequence number.
    pub ledger_seq: u32,
    /// Ledger hash (uppercase hex).
    pub ledger_hash: String,
    /// Parent ledger hash (uppercase hex).
    pub parent_hash: String,
    /// Ledger close time (Ripple epoch seconds).
    pub close_time: u32,
    /// Parent ledger close time (Ripple epoch seconds).
    pub parent_close_time: u32,
    /// Close time resolution in seconds.
    pub close_time_resolution: u8,
    /// Total XRP drops.
    pub total_coins: u64,
    /// Transactions ordered ascending by `TransactionIndex`.
    pub txs: Vec<RippledTx>,
}

/// A single validated transaction + canonical binary metadata from `rippled`.
#[derive(Debug, Clone)]
pub struct RippledTx {
    /// Canonical transaction hash (uppercase hex).
    pub tx_hash: String,
    /// Canonical binary transaction blob (uppercase hex).
    pub tx_blob: String,
    /// Canonical binary `TransactionMetaData` blob (uppercase hex).
    pub meta_blob: String,
    /// `TransactionIndex` within the ledger.
    pub tx_index: u32,
}

enum PooledStream {
    Plain(TcpStream),
    Tls(Box<SslStream<TcpStream>>),
}

impl std::fmt::Debug for PooledStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Plain(_) => f.write_str("PooledStream::Plain"),
            Self::Tls(_) => f.write_str("PooledStream::Tls"),
        }
    }
}

/// Async JSON-RPC client for querying a `rippled` node over HTTP or HTTPS.
#[derive(Debug, Clone)]
pub struct RippledRpcClient {
    tls: Option<Arc<SslConnector>>,
    host: String,
    port: u16,
    path: String,
    request_timeout: Duration,
    pool: Arc<Mutex<Vec<PooledStream>>>,
}

impl RippledRpcClient {
    /// Parses an `http://` or `https://` `rippled` JSON-RPC endpoint URL.
    pub fn new(url: &str) -> Result<Self, PitwallError> {
        let (use_tls, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(PitwallError::InvalidArg(format!(
                "RPC URL must start with http:// or https://: {url}"
            )));
        };

        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, "/".to_string()),
        };

        let default_port = if use_tls { 443 } else { 80 };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => {
                let port: u16 = p
                    .parse()
                    .map_err(|_| PitwallError::InvalidArg(format!("invalid port in URL: {url}")))?;
                (h.to_string(), port)
            }
            None => (authority.to_string(), default_port),
        };

        if host.is_empty() {
            return Err(PitwallError::InvalidArg(format!(
                "empty host in URL: {url}"
            )));
        }

        let tls = if use_tls {
            let mut builder = SslConnector::builder(SslMethod::tls())
                .map_err(|e| PitwallError::Tls(e.to_string()))?;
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
            Some(Arc::new(builder.build()))
        } else {
            None
        };

        Ok(Self {
            tls,
            host,
            port,
            path,
            request_timeout: Duration::from_secs(20),
            pool: Arc::new(Mutex::new(Vec::new())),
        })
    }

    async fn open_stream(&self) -> Result<PooledStream, PitwallError> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port)).await?;
        let _ = tcp.set_nodelay(true);
        if let Some(connector) = &self.tls {
            let ssl = connector
                .configure()
                .map_err(|e| PitwallError::Tls(e.to_string()))?
                .into_ssl(&self.host)
                .map_err(|e| PitwallError::Tls(e.to_string()))?;
            let mut stream =
                SslStream::new(ssl, tcp).map_err(|e| PitwallError::Tls(e.to_string()))?;
            Pin::new(&mut stream)
                .connect()
                .await
                .map_err(|e| PitwallError::Tls(e.to_string()))?;
            Ok(PooledStream::Tls(Box::new(stream)))
        } else {
            Ok(PooledStream::Plain(tcp))
        }
    }

    /// Executes a raw `rippled` JSON-RPC call and returns the `"result"` object,
    /// retrying automatically on rate-limit (`tooBusy` / `slowDown` / HTTP 429/503) or transient
    /// network/timeout errors with exponential backoff.
    pub async fn call(&self, method: &str, params: Value) -> Result<Value, PitwallError> {
        let body = serde_json::to_vec(&json!({
            "method": method,
            "params": [params],
        }))?;

        let host_header = if (self.tls.is_some() && self.port == 443)
            || (self.tls.is_none() && self.port == 80)
        {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };

        let req_bytes = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            self.path,
            host_header,
            body.len()
        );

        const MAX_ATTEMPTS: u32 = 7;
        for attempt in 0..MAX_ATTEMPTS {
            let pooled = self.pool.lock().ok().and_then(|mut g| g.pop());
            let from_pool = pooled.is_some();
            let io_res = timeout(self.request_timeout, async {
                let mut stream = match pooled {
                    Some(s) => s,
                    None => self.open_stream().await?,
                };
                let (raw, keep_alive) = match &mut stream {
                    PooledStream::Plain(s) => {
                        exchange_http_keepalive(s, req_bytes.as_bytes(), &body).await?
                    }
                    PooledStream::Tls(s) => {
                        exchange_http_keepalive(s.as_mut(), req_bytes.as_bytes(), &body).await?
                    }
                };
                Ok::<_, PitwallError>((raw, keep_alive.then_some(stream)))
            })
            .await;

            let (raw_resp, return_stream) = match io_res {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => {
                    if from_pool && attempt + 1 < MAX_ATTEMPTS {
                        // Pooled socket closed by peer; immediately retry on a fresh socket.
                        continue;
                    }
                    if attempt + 1 < MAX_ATTEMPTS {
                        let backoff_ms = 500u64 * (1u64 << attempt.min(4));
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        continue;
                    }
                    return Err(e);
                }
                Err(_) => {
                    if attempt + 1 < MAX_ATTEMPTS {
                        let backoff_ms = 500u64 * (1u64 << attempt.min(4));
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        continue;
                    }
                    return Err(PitwallError::Rpc(format!("RPC timeout calling {method}")));
                }
            };

            let status = parse_http_status(&raw_resp);
            if let Some(stream) = return_stream {
                if !matches!(status, Some(429 | 500..=599)) {
                    if let Ok(mut g) = self.pool.lock() {
                        if g.len() < 16 {
                            g.push(stream);
                        }
                    }
                }
            }
            if matches!(status, Some(429 | 502 | 503 | 504)) && attempt + 1 < MAX_ATTEMPTS {
                let backoff_ms = 1000u64 * (1u64 << attempt.min(4));
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                continue;
            }

            let json_body = match parse_http_body(&raw_resp) {
                Ok(b) => b,
                Err(e) if attempt + 1 < MAX_ATTEMPTS => {
                    let backoff_ms = 500u64 * (1u64 << attempt.min(4));
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    let _ = e;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let parsed: Value = match serde_json::from_slice(&json_body) {
                Ok(v) => v,
                Err(e) if attempt + 1 < MAX_ATTEMPTS => {
                    let backoff_ms = 500u64 * (1u64 << attempt.min(4));
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    let _ = e;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let result = parsed
                .get("result")
                .cloned()
                .ok_or_else(|| PitwallError::Rpc(format!("missing `result` for {method}")))?;

            let err_str = result.get("error").and_then(Value::as_str);
            if matches!(
                err_str,
                Some("tooBusy" | "slowDown" | "noCurrent" | "noNetwork")
            ) && attempt + 1 < MAX_ATTEMPTS
            {
                let backoff_ms = 1500u64 * (1u64 << attempt.min(3));
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                continue;
            }
            return Ok(result);
        }
        Err(PitwallError::Rpc(format!(
            "RPC {method} exhausted {MAX_ATTEMPTS} retries"
        )))
    }

    /// Returns the latest validated ledger sequence on the remote `rippled` node.
    pub async fn validated_seq(&self) -> Result<u32, PitwallError> {
        let res = self.call("ledger_closed", json!({})).await?;
        if let Some(err) = res.get("error") {
            return Err(PitwallError::Rpc(format!("ledger_closed error: {err}")));
        }
        let seq = res
            .get("ledger_index")
            .and_then(Value::as_u64)
            .ok_or_else(|| PitwallError::Rpc("missing ledger_index in ledger_closed".into()))?;
        Ok(seq as u32)
    }

    /// Fetches a validated ledger header (without transactions).
    pub async fn ledger_header(&self, seq: u32) -> Result<RippledLedger, PitwallError> {
        let res = self
            .call(
                "ledger",
                json!({
                    "ledger_index": seq,
                    "transactions": false,
                    "expand": false,
                }),
            )
            .await?;
        parse_rippled_ledger(&res, seq, false)
    }

    /// Fetches a validated ledger with expanded binary transactions and binary metadata,
    /// sorted ascending by `TransactionIndex`.
    pub async fn ledger_expanded_binary(&self, seq: u32) -> Result<RippledLedger, PitwallError> {
        let res = self
            .call(
                "ledger",
                json!({
                    "ledger_index": seq,
                    "transactions": true,
                    "expand": true,
                    "binary": true,
                }),
            )
            .await?;
        parse_rippled_ledger(&res, seq, true)
    }

    /// Fetches a single binary SLE (`node_binary`) at `seq` by 64-char hex `index`.
    /// Returns `Ok(None)` if `rippled` reports `entryNotFound`.
    pub async fn ledger_entry_binary(
        &self,
        seq: u32,
        index_hex: &str,
    ) -> Result<Option<Vec<u8>>, PitwallError> {
        let res = self
            .call(
                "ledger_entry",
                json!({
                    "index": index_hex,
                    "ledger_index": seq,
                    "binary": true,
                }),
            )
            .await?;
        if let Some(err) = res.get("error").and_then(Value::as_str) {
            if err == "entryNotFound" {
                return Ok(None);
            }
            return Err(PitwallError::Rpc(format!(
                "ledger_entry({index_hex}@{seq}) error: {res}"
            )));
        }
        let hex_blob = res
            .get("node_binary")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                PitwallError::Rpc(format!("missing node_binary for {index_hex}@{seq}"))
            })?;
        Ok(Some(hex::decode(hex_blob)?))
    }

    /// Concurrently fetches a batch of binary SLEs at `seq` with bounded parallelism.
    pub async fn ledger_entries_binary_batch(
        &self,
        seq: u32,
        keys: &[Hash256],
        max_concurrency: usize,
    ) -> Result<Vec<(Hash256, Option<Vec<u8>>)>, PitwallError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let sem = Arc::new(Semaphore::new(max_concurrency.max(1)));
        #[allow(clippy::type_complexity)]
        let mut set: JoinSet<Result<(Hash256, Option<Vec<u8>>), PitwallError>> = JoinSet::new();
        for &key in keys {
            let client = self.clone();
            let sem = Arc::clone(&sem);
            set.spawn(async move {
                let _permit = sem
                    .acquire_owned()
                    .await
                    .map_err(|_| PitwallError::Rpc("batch semaphore closed".into()))?;
                let k_hex = hex::encode_upper(key.as_bytes());
                let val = client.ledger_entry_binary(seq, &k_hex).await?;
                Ok((key, val))
            });
        }
        let mut out = Vec::with_capacity(keys.len());
        while let Some(joined) = set.join_next().await {
            let res = joined.map_err(|e| PitwallError::Rpc(format!("batch task failed: {e}")))?;
            out.push(res?);
        }
        Ok(out)
    }

    /// Fetches up to `limit` top CLOB offers' `(index, BookDirectory)` keys for a
    /// `(taker_pays, taker_gets)` order book at `seq`. Used to seed untouched alternative
    /// paths (or the first surviving offer behind consumed top-of-book offers) on multi-path
    /// `Payment` and `OfferCreate` transactions so `OpenView::succ()` discovers live CLOB
    /// liquidity and sets `ammContext.multiPath()` identically to `rippled`.
    pub async fn book_top_offer_keys(
        &self,
        seq: u32,
        taker_pays: &Value,
        taker_gets: &Value,
        limit: usize,
    ) -> Result<Vec<(Hash256, Option<Hash256>)>, PitwallError> {
        let parse_hash = |offer: &Value, field: &str| -> Option<Hash256> {
            let raw = hex::decode(offer.get(field)?.as_str()?).ok()?;
            let arr: [u8; 32] = raw.try_into().ok()?;
            Some(Hash256(arr))
        };
        let res = self
            .call(
                "book_offers",
                json!({
                    "ledger_index": seq,
                    "taker_pays": taker_pays,
                    "taker_gets": taker_gets,
                    "limit": limit.max(1),
                }),
            )
            .await?;
        let mut out = Vec::new();
        if let Some(offers) = res.get("offers").and_then(Value::as_array) {
            for offer in offers {
                if let Some(idx) = parse_hash(offer, "index") {
                    out.push((idx, parse_hash(offer, "BookDirectory")));
                }
            }
        }
        Ok(out)
    }
}

async fn exchange_http_keepalive<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    head: &[u8],
    body: &[u8],
) -> Result<(Vec<u8>, bool), PitwallError> {
    stream.write_all(head).await?;
    stream.write_all(body).await?;
    stream.flush().await?;

    let mut buf = Vec::with_capacity(16 * 1024);
    let mut tmp = [0u8; 8192];
    let sep = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(PitwallError::Rpc(
                "unexpected EOF reading HTTP headers".into(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let headers = std::str::from_utf8(&buf[..sep])
        .map_err(|_| PitwallError::Rpc("non-UTF8 HTTP headers".into()))?;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut server_close = false;
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().ok();
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if k.eq_ignore_ascii_case("connection")
                && v.to_ascii_lowercase().contains("close")
            {
                server_close = true;
            }
        }
    }

    let body_start = sep + 4;
    if let Some(len) = content_length {
        let total = body_start + len;
        while buf.len() < total {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(PitwallError::Rpc("unexpected EOF reading HTTP body".into()));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        buf.truncate(total);
        return Ok((buf, !server_close));
    }
    if is_chunked {
        loop {
            if chunked_complete(&buf[body_start..]) {
                return Ok((buf, !server_close));
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(PitwallError::Rpc(
                    "unexpected EOF reading chunked body".into(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    stream.read_to_end(&mut buf).await?;
    Ok((buf, false))
}

fn chunked_complete(body: &[u8]) -> bool {
    let mut pos = 0usize;
    while pos < body.len() {
        let Some(rel_end) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return false;
        };
        let Ok(line) = std::str::from_utf8(&body[pos..pos + rel_end]) else {
            return false;
        };
        let size_str = line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_str, 16) else {
            return false;
        };
        pos += rel_end + 2;
        if chunk_len == 0 {
            return body[pos..].starts_with(b"\r\n");
        }
        if pos + chunk_len + 2 > body.len() {
            return false;
        }
        pos += chunk_len + 2;
    }
    false
}

fn parse_http_status(raw: &[u8]) -> Option<u16> {
    let line_end = raw.windows(2).position(|w| w == b"\r\n")?;
    let line = std::str::from_utf8(&raw[..line_end]).ok()?;
    let code_str = line.split_whitespace().nth(1)?;
    code_str.parse::<u16>().ok()
}

fn parse_http_body(raw: &[u8]) -> Result<Vec<u8>, PitwallError> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            PitwallError::Rpc("malformed HTTP response (no header terminator)".into())
        })?;
    let headers = std::str::from_utf8(&raw[..sep])
        .map_err(|_| PitwallError::Rpc("non-UTF8 HTTP headers".into()))?;
    let body = &raw[sep + 4..];

    let is_chunked = headers.lines().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    if !is_chunked {
        return Ok(body.to_vec());
    }

    let mut out = Vec::with_capacity(body.len());
    let mut pos = 0usize;
    while pos < body.len() {
        let Some(rel_end) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&body[pos..pos + rel_end])
            .map_err(|_| PitwallError::Rpc("invalid chunk size".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_line, 16)
            .map_err(|_| PitwallError::Rpc(format!("bad hex chunk len: {size_line}")))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > body.len() {
            return Err(PitwallError::Rpc("truncated chunked HTTP body".into()));
        }
        out.extend_from_slice(&body[pos..pos + chunk_len]);
        pos += chunk_len;
        if body[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

fn parse_rippled_ledger(
    res: &Value,
    requested_seq: u32,
    with_txs: bool,
) -> Result<RippledLedger, PitwallError> {
    if let Some(err) = res.get("error") {
        return Err(PitwallError::Rpc(format!("ledger RPC error: {err}")));
    }
    let lgr = res
        .get("ledger")
        .ok_or_else(|| PitwallError::Rpc("missing `ledger` object in response".into()))?;

    let ledger_seq = opt_u64_field(lgr, "ledger_index")
        .or_else(|| opt_u64_field(res, "ledger_index"))
        .unwrap_or(u64::from(requested_seq)) as u32;
    let ledger_hash = lgr
        .get("ledger_hash")
        .or_else(|| res.get("ledger_hash"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_uppercase();
    let mut parent_hash = lgr
        .get("parent_hash")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let mut close_time = opt_u64_field(lgr, "close_time").map(|v| v as u32);
    let mut parent_close_time = opt_u64_field(lgr, "parent_close_time").map(|v| v as u32);
    let mut close_time_resolution = opt_u64_field(lgr, "close_time_resolution").map(|v| v as u8);
    let mut total_coins = opt_u64_field(lgr, "total_coins");

    // When `binary: true` is requested, rippled/Clio omit JSON header fields and return
    // the 118-byte (or 150-byte with hash) canonical header in `ledger.ledger_data`.
    let needs_binary_fallback = parent_hash.is_none()
        || close_time.is_none()
        || parent_close_time.is_none()
        || close_time_resolution.is_none()
        || total_coins.is_none();
    if needs_binary_fallback {
        if let Some(hex_hdr) = lgr.get("ledger_data").and_then(Value::as_str) {
            let raw = hex::decode(hex_hdr).map_err(|e| {
                PitwallError::Rpc(format!("invalid hex in ledger.ledger_data: {e}"))
            })?;
            let hdr =
                xrpl_shamap::LedgerHeader::decode_raw(&raw, raw.len() >= 150).map_err(|e| {
                    PitwallError::Rpc(format!("invalid binary ledger header in ledger_data: {e}"))
                })?;
            parent_hash.get_or_insert_with(|| hex::encode_upper(hdr.parent_hash));
            close_time.get_or_insert(hdr.close_time);
            parent_close_time.get_or_insert(hdr.parent_close_time);
            close_time_resolution.get_or_insert(hdr.close_time_resolution);
            total_coins.get_or_insert(hdr.drops);
        }
    }

    let parent_hash = parent_hash.unwrap_or_default();
    let close_time = close_time.unwrap_or(0);
    let parent_close_time = parent_close_time.unwrap_or(0);
    let close_time_resolution = close_time_resolution.unwrap_or(10);
    let total_coins = total_coins.unwrap_or(0);

    let mut txs = Vec::new();
    if with_txs {
        if let Some(arr) = lgr.get("transactions").and_then(Value::as_array) {
            for item in arr {
                let tx_blob = item
                    .get("tx_blob")
                    .and_then(Value::as_str)
                    .ok_or_else(|| PitwallError::Rpc("missing tx_blob in ledger tx".into()))?
                    .to_ascii_uppercase();
                let tx_hash = match item.get("hash").and_then(Value::as_str) {
                    Some(h) if !h.is_empty() => h.to_ascii_uppercase(),
                    _ => {
                        let raw_tx = hex::decode(&tx_blob)?;
                        let mut prefixed = Vec::with_capacity(4 + raw_tx.len());
                        prefixed.extend_from_slice(b"TXN\0");
                        prefixed.extend_from_slice(&raw_tx);
                        hex::encode_upper(xrpl_crypto::sha512_half(&prefixed))
                    }
                };
                let meta_blob = item
                    .get("meta")
                    .or_else(|| item.get("metaData"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| PitwallError::Rpc(format!("missing binary meta in {tx_hash}")))?
                    .to_ascii_uppercase();

                let meta_bytes = hex::decode(&meta_blob)?;
                let meta_obj = xrpl_codec::deserialize(&meta_bytes)?;
                let tx_index = meta_obj
                    .get_u32(&xrpl_codec::sf::TRANSACTION_INDEX)
                    .unwrap_or(txs.len() as u32);

                txs.push(RippledTx {
                    tx_hash,
                    tx_blob,
                    meta_blob,
                    tx_index,
                });
            }
            txs.sort_by_key(|t| t.tx_index);
        }
    }

    Ok(RippledLedger {
        ledger_seq,
        ledger_hash,
        parent_hash,
        close_time,
        parent_close_time,
        close_time_resolution,
        total_coins,
        txs,
    })
}

fn opt_u64_field(obj: &Value, key: &str) -> Option<u64> {
    let val = obj.get(key)?;
    val.as_u64().or_else(|| val.as_str()?.parse::<u64>().ok())
}
