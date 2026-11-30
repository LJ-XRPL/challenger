//! Operator tooling subcommands (`challenger doctor | keys | watch | shadow | amendments | snapshot | upgrade`).

pub mod amendments;
pub mod doctor;
pub mod keys;
pub mod shadow;
pub mod snapshot;
pub mod upgrade;
pub mod watch;

use std::pin::Pin;
use std::process::ExitCode;
use std::time::Duration;

use openssl::ssl::{SslConnector, SslMethod};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_openssl::SslStream;

use crate::error::ValidatorError;

/// Dispatches an operator tooling subcommand (`doctor`, `keys`, `watch`, `shadow`,
/// `amendments`, `snapshot`, `upgrade`).
pub async fn run_ops_subcommand(sub: &str, args: &[String]) -> ExitCode {
    let res = match sub {
        "doctor" => doctor::run(args).await,
        "keys" => keys::run(args),
        "watch" => watch::run(args).await,
        "shadow" => shadow::run(args).await,
        "amendments" => amendments::run(args).await,
        "snapshot" => snapshot::run(args),
        "upgrade" => upgrade::run(args).await,
        other => Err(ValidatorError::Config(format!(
            "unknown operator subcommand `{other}`"
        ))),
    };
    match res {
        Ok(code) => code,
        Err(e) => {
            eprintln!("challenger {sub} error: {e}");
            ExitCode::from(1)
        }
    }
}

const MAX_HTTP_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

/// Returns the value immediately following `flag` in `args`, if present.
pub(crate) fn flag_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

/// Parses an optional `u64` CLI flag value, returning `ValidatorError::Config` if malformed.
pub(crate) fn flag_u64(args: &[String], flag: &str) -> Result<Option<u64>, ValidatorError> {
    match flag_val(args, flag) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<u64>()
            .map(Some)
            .map_err(|_| ValidatorError::Config(format!("invalid {flag} value `{raw}`"))),
    }
}

fn reject_crlf(label: &str, value: &str) -> Result<(), ValidatorError> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n') {
        return Err(ValidatorError::Config(format!(
            "{label} must not contain CR or LF"
        )));
    }
    Ok(())
}

/// Minimal zero-external-HTTP-client async HTTP/HTTPS request helper shared by operator tools.
pub(crate) async fn http_request(
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
    req_timeout: Duration,
) -> Result<(u16, Vec<u8>), ValidatorError> {
    reject_crlf("HTTP method", method)?;
    let (use_tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(ValidatorError::Config(format!(
            "URL must start with http:// or https://: {url}"
        )));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let default_port = if use_tls { 443 } else { 80 };
    let (host, port) = if let Some(rest_v6) = authority.strip_prefix('[') {
        let (h, after) = rest_v6
            .split_once(']')
            .ok_or_else(|| ValidatorError::Config(format!("invalid IPv6 host in URL: {url}")))?;
        let port = match after {
            "" => default_port,
            s if s.starts_with(':') => s[1..]
                .parse::<u16>()
                .map_err(|_| ValidatorError::Config(format!("invalid port in URL: {url}")))?,
            _ => {
                return Err(ValidatorError::Config(format!(
                    "invalid IPv6 authority in URL: {url}"
                )))
            }
        };
        (h.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (
                h.to_owned(),
                p.parse::<u16>()
                    .map_err(|_| ValidatorError::Config(format!("invalid port in URL: {url}")))?,
            ),
            None => (authority.to_owned(), default_port),
        }
    };
    let host_for_header = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if (use_tls && port == 443) || (!use_tls && port == 80) {
        host_for_header
    } else {
        format!("{host_for_header}:{port}")
    };
    reject_crlf("URL path", path)?;
    reject_crlf("Host header", &host_header)?;
    for (k, v) in extra_headers {
        reject_crlf("header name", k)?;
        reject_crlf("header value", v)?;
    }

    let payload = body.unwrap_or(&[]);
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: challenger/{}\r\nConnection: close\r\n",
        env!("CARGO_PKG_VERSION")
    );
    if !payload.is_empty() || method.eq_ignore_ascii_case("POST") {
        head.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");

    let raw = timeout(req_timeout, async {
        let tcp = TcpStream::connect((host.as_str(), port)).await?;
        if use_tls {
            let mut builder = SslConnector::builder(SslMethod::tls())
                .map_err(|e| ValidatorError::Startup(format!("TLS init failed: {e}")))?;
            let _ = builder.set_default_verify_paths();
            for ca in [
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/cert.pem",
            ] {
                if std::path::Path::new(ca).exists() {
                    let _ = builder.set_ca_file(ca);
                    break;
                }
            }
            let connector = builder.build();
            let ssl = connector
                .configure()
                .map_err(|e| ValidatorError::Startup(format!("TLS config failed: {e}")))?
                .into_ssl(&host)
                .map_err(|e| ValidatorError::Startup(format!("TLS SNI failed: {e}")))?;
            let mut stream = SslStream::new(ssl, tcp)
                .map_err(|e| ValidatorError::Startup(format!("TLS stream failed: {e}")))?;
            Pin::new(&mut stream)
                .connect()
                .await
                .map_err(|e| ValidatorError::Startup(format!("TLS handshake failed: {e}")))?;
            exchange_http(&mut stream, head.as_bytes(), payload).await
        } else {
            let mut stream = tcp;
            exchange_http(&mut stream, head.as_bytes(), payload).await
        }
    })
    .await
    .map_err(|_| ValidatorError::Startup(format!("HTTP request timed out: {url}")))??;

    parse_http_response(&raw)
}

/// Calls a `rippled` / `challenger` JSON-RPC endpoint and returns the parsed `"result"` JSON object.
pub(crate) async fn json_rpc_call(
    url: &str,
    method: &str,
    params: Value,
) -> Result<Value, ValidatorError> {
    let body = serde_json::to_vec(&json!({ "method": method, "params": [params] }))?;
    let (status, resp_body) = http_request(
        "POST",
        url,
        Some(&body),
        &[("Content-Type", "application/json")],
        Duration::from_secs(10),
    )
    .await?;
    if status >= 400 {
        return Err(ValidatorError::Startup(format!(
            "RPC {method} returned HTTP {status}"
        )));
    }
    let parsed: Value = serde_json::from_slice(&resp_body)?;
    let result = parsed
        .get("result")
        .cloned()
        .ok_or_else(|| ValidatorError::Startup(format!("missing `result` in RPC {method}")))?;
    if result.get("status").and_then(Value::as_str) == Some("error")
        || result.get("error").is_some()
    {
        let err = result
            .get("error_message")
            .or_else(|| result.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("unknown RPC error");
        return Err(ValidatorError::Startup(format!(
            "RPC {method} error: {err}"
        )));
    }
    Ok(result)
}

async fn exchange_http<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    head: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, ValidatorError> {
    stream.write_all(head).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    let mut out = Vec::with_capacity(8192);
    stream
        .take(MAX_HTTP_RESPONSE_BYTES + 1)
        .read_to_end(&mut out)
        .await?;
    if out.len() as u64 > MAX_HTTP_RESPONSE_BYTES {
        return Err(ValidatorError::Startup(
            "HTTP response exceeds 16 MiB limit".to_owned(),
        ));
    }
    Ok(out)
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), ValidatorError> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| ValidatorError::Startup("malformed HTTP response".to_owned()))?;
    let headers = std::str::from_utf8(&raw[..sep])
        .map_err(|_| ValidatorError::Startup("non-UTF8 HTTP headers".to_owned()))?;
    let status = headers
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| ValidatorError::Startup("invalid HTTP status line".to_owned()))?;
    let body = &raw[sep + 4..];
    let is_chunked = headers.lines().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    if !is_chunked {
        return Ok((status, body.to_vec()));
    }
    let mut out = Vec::with_capacity(body.len());
    let mut pos = 0usize;
    while pos < body.len() {
        let Some(rel) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let sz_line = std::str::from_utf8(&body[pos..pos + rel])
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let len = usize::from_str_radix(sz_line, 16)
            .map_err(|_| ValidatorError::Startup("invalid HTTP chunk size".to_owned()))?;
        pos += rel + 2;
        if len == 0 {
            break;
        }
        if body.len().saturating_sub(pos) < len {
            return Err(ValidatorError::Startup("truncated HTTP chunk".to_owned()));
        }
        out.extend_from_slice(&body[pos..pos + len]);
        pos += len;
        if body[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }
    Ok((status, out))
}
