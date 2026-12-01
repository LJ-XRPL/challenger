//! Bounded, IPv6-safe, CRLF-checked HTTP/1.1 and HTTPS client helpers.
//!
//! Uses `tokio` and `tokio-openssl` (already required by the overlay transport)
//! so workspace binaries can fetch signed UNLs and make small HTTP(S) requests
//! without pulling in an additional HTTP client stack.

use std::path::Path;
use std::time::Duration;

use openssl::ssl::{SslConnector, SslMethod};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;

/// Default timeout used by [`fetch_https_body`].
const DEFAULT_HTTPS_TIMEOUT: Duration = Duration::from_secs(15);

/// Perform a bounded HTTP/1.1 or HTTPS request and return `(status_code, body)`.
///
/// Validates all request-line and header fields against CRLF / control-byte
/// injection, handles bracketed IPv6 literals, enforces `timeout` across the
/// full connect/TLS/I/O cycle, and caps the raw response size at `max_bytes`.
pub async fn http_request(
    method: &str,
    url: &str,
    body: Option<&str>,
    extra_headers: &[(&str, &str)],
    timeout: Duration,
    max_bytes: usize,
) -> Result<(u16, String), String> {
    validate_token("HTTP method", method)?;
    let parsed = parse_url(url)?;
    validate_path(&parsed.path)?;

    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: xrpl-rs/0.1.0\r\nConnection: close\r\n",
        parsed.path, parsed.host_header
    );

    let mut has_content_length = false;
    for &(name, value) in extra_headers {
        validate_header_name(name)?;
        validate_header_value(name, value)?;
        if name.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        }
        req.push_str(name);
        req.push_str(": ");
        req.push_str(value);
        req.push_str("\r\n");
    }
    if let Some(b) = body {
        if !has_content_length {
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
    }
    req.push_str("\r\n");
    if let Some(b) = body {
        req.push_str(b);
    }

    let raw = tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect((parsed.host.as_str(), parsed.port))
            .await
            .map_err(|e| format!("TCP connect failed: {e}"))?;

        if parsed.use_tls {
            let mut stream = connect_tls(tcp, &parsed.host).await?;
            send_and_read(&mut stream, req.as_bytes(), max_bytes).await
        } else {
            let mut stream = tcp;
            send_and_read(&mut stream, req.as_bytes(), max_bytes).await
        }
    })
    .await
    .map_err(|_| "HTTP request timeout".to_owned())??;

    parse_response(&raw)
}

/// Fetch a UTF-8 body from an `https://` URL, requiring HTTP 200 and capping
/// the raw response size at `max_bytes`.
pub async fn fetch_https_body(url: &str, max_bytes: usize) -> Result<String, String> {
    if !url.starts_with("https://") {
        return Err(format!("only https:// URLs are supported: {url}"));
    }
    let (status, body) = http_request(
        "GET",
        url,
        None,
        &[("Accept", "application/json")],
        DEFAULT_HTTPS_TIMEOUT,
        max_bytes,
    )
    .await?;
    if status != 200 {
        return Err(format!("non-200 status: {status}"));
    }
    Ok(body)
}

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` body with overflow checking.
pub fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err("truncated chunked body".to_owned());
        };
        let size_str = std::str::from_utf8(&input[..pos])
            .map_err(|_| "invalid chunk size".to_owned())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| format!("invalid hex chunk size '{size_str}'"))?;
        input = &input[pos + 2..];
        if size == 0 {
            break;
        }
        let Some(need) = size.checked_add(2) else {
            return Err("chunk size overflow".to_owned());
        };
        if input.len() < need {
            return Err("chunk exceeds remaining bytes".to_owned());
        }
        if &input[size..need] != b"\r\n" {
            return Err("missing chunk CRLF terminator".to_owned());
        }
        out.extend_from_slice(&input[..size]);
        input = &input[need..];
    }
    Ok(out)
}

struct ParsedUrl {
    use_tls: bool,
    host: String,
    port: u16,
    host_header: String,
    path: String,
}

fn parse_url(url: &str) -> Result<ParsedUrl, String> {
    let (use_tls, default_port, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, 80u16, r)
    } else {
        return Err(format!("unsupported URL scheme: {url}"));
    };

    let (host_port, path) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'?' => (&rest[..idx], format!("/{}", &rest[idx..])),
        Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
        None => (rest, "/".to_owned()),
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

    validate_token("URL host", host)?;
    let host_header = match (is_ipv6, port == default_port) {
        (true, true) => format!("[{host}]"),
        (true, false) => format!("[{host}]:{port}"),
        (false, true) => host.to_owned(),
        (false, false) => format!("{host}:{port}"),
    };

    Ok(ParsedUrl {
        use_tls,
        host: host.to_owned(),
        port,
        host_header,
        path,
    })
}

fn validate_token(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("empty {label}"));
    }
    if value.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!("invalid character in {label}"));
    }
    Ok(())
}

fn validate_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/') || path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("invalid HTTP request path".to_owned());
    }
    Ok(())
}

fn validate_header_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b':') {
        return Err(format!("invalid HTTP header name '{name}'"));
    }
    Ok(())
}

fn validate_header_value(name: &str, value: &str) -> Result<(), String> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(format!("invalid CRLF/NUL in HTTP header '{name}'"));
    }
    Ok(())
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
    std::pin::Pin::new(&mut stream)
        .connect()
        .await
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    Ok(stream)
}

async fn send_and_read<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    req: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    stream
        .write_all(req)
        .await
        .map_err(|e| format!("HTTP write failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("HTTP flush failed: {e}"))?;

    let mut raw = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    stream
        .take(limit)
        .read_to_end(&mut raw)
        .await
        .map_err(|e| format!("HTTP read failed: {e}"))?;
    if raw.len() > max_bytes {
        return Err(format!("HTTP response exceeds {max_bytes} byte limit"));
    }
    Ok(raw)
}

fn parse_response(raw: &[u8]) -> Result<(u16, String), String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response (no header terminator)".to_owned())?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|e| format!("bad headers: {e}"))?;
    let status_line = head.lines().next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: {status_line}"))?;

    let body_bytes = &raw[split + 4..];
    let is_chunked = head.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:")
            && l.to_ascii_lowercase().contains("chunked")
    });
    let decoded = if is_chunked {
        decode_chunked(body_bytes)?
    } else {
        body_bytes.to_vec()
    };
    let body = String::from_utf8(decoded).map_err(|e| format!("non-UTF8 HTTP body: {e}"))?;
    Ok((status, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_chunked_roundtrip_and_errors() {
        let raw = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw).unwrap(), b"Wikipedia");
        assert!(decode_chunked(b"ffffffffffffffff\r\nabc\r\n").is_err());
        assert!(decode_chunked(b"4\r\nWikiXX0\r\n\r\n").is_err());
    }

    #[test]
    fn parse_url_handles_ipv6_and_ports() {
        let u = parse_url("https://[::1]:8443/vl.json?v=1").unwrap();
        assert!(u.use_tls);
        assert_eq!(u.host, "::1");
        assert_eq!(u.port, 8443);
        assert_eq!(u.host_header, "[::1]:8443");
        assert_eq!(u.path, "/vl.json?v=1");

        let u2 = parse_url("http://[2001:db8::1]").unwrap();
        assert!(!u2.use_tls);
        assert_eq!(u2.host, "2001:db8::1");
        assert_eq!(u2.port, 80);
        assert_eq!(u2.host_header, "[2001:db8::1]");
        assert_eq!(u2.path, "/");
    }

    #[test]
    fn rejects_crlf_injection() {
        assert!(validate_path("/ok\r\nEvil: 1").is_err());
        assert!(validate_header_value("X-Test", "a\r\nb").is_err());
        assert!(validate_header_name("Bad:Name").is_err());
        assert!(validate_token("HTTP method", "GET\r\n").is_err());
    }
}
