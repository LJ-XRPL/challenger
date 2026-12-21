//! Zero-dependency Streamable HTTP MCP server (`POST /mcp`), OpenAPI 3.1 schema (`/openapi.json`),
//! and OAuth 2.1 Protected Resource metadata for Claude.ai, ChatGPT Connectors, and Custom GPTs.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::mcp::{tool_definitions, McpServer, MCP_PROTOCOL_VERSION};

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_CONCURRENT_CONNS: usize = 128;
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Serves Streamable HTTP MCP + OpenAPI 3.1 on `bind_addr`.
pub async fn serve_http(bind_addr: SocketAddr, server: McpServer) -> std::io::Result<()> {
    let env_token = std::env::var("CHALLENGER_MCP_AUTH_TOKEN")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let has_auth_token = server.auth_token().is_some() || env_token.is_some();
    let allow_unauth_nonloopback = std::env::var("CHALLENGER_MCP_ALLOW_UNAUTH_NONLOOPBACK")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    if !bind_addr.ip().is_loopback() && !has_auth_token {
        if !allow_unauth_nonloopback {
            tracing::error!(
                addr = %bind_addr,
                "refusing to bind challenger-mcp HTTP server to non-loopback address without auth token (set --auth-token / CHALLENGER_MCP_AUTH_TOKEN, or CHALLENGER_MCP_ALLOW_UNAUTH_NONLOOPBACK=1 to override)"
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing non-loopback HTTP bind without auth token (set CHALLENGER_MCP_AUTH_TOKEN or CHALLENGER_MCP_ALLOW_UNAUTH_NONLOOPBACK=1)",
            ));
        }
        tracing::warn!(
            addr = %bind_addr,
            "SECURITY WARNING: challenger-mcp HTTP server bound to non-loopback address WITHOUT auth token"
        );
    } else if !has_auth_token {
        tracing::warn!(
            addr = %bind_addr,
            "challenger-mcp HTTP server starting without Bearer auth token (loopback-only)"
        );
    }

    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    tracing::info!(addr = %local_addr, "challenger-mcp HTTP server listening");
    let bound_ip = local_addr.ip();
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    loop {
        let (stream, _peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                tracing::warn!(error = %err, "challenger-mcp HTTP accept error; retrying");
                tokio::time::sleep(Duration::from_millis(25)).await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
            tracing::warn!(
                limit = MAX_CONCURRENT_CONNS,
                "HTTP connection limit reached; dropping excess connection"
            );
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let srv = server.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_conn(stream, bound_ip, srv).await;
        });
    }
}

fn is_valid_port(p: &str) -> bool {
    !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit())
}

fn strip_host_port(raw: &str) -> Option<&str> {
    let s = raw.trim();
    if s.is_empty()
        || s.bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let after = &rest[end + 1..];
        if !after.is_empty() {
            let port = after.strip_prefix(':')?;
            if !is_valid_port(port) {
                return None;
            }
        }
        return Some(&s[..=end + 1]);
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => {
            if is_valid_port(p) && !h.is_empty() {
                Some(h)
            } else {
                None
            }
        }
        _ => Some(s),
    }
}

fn host_from_url(url: &str) -> Option<&str> {
    let rest = url.trim().split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split('/').next()?;
    let host = strip_host_port(authority)?;
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

/// Validates the HTTP `Host` header against loopback, the configured bind IP, and
/// `challenger.lukejudges.com` / `public_url` to prevent DNS-rebinding attacks.
#[must_use]
pub fn is_allowed_host(host_header: Option<&str>, bind_ip: IpAddr, public_url: &str) -> bool {
    let Some(raw) = host_header else {
        return false;
    };
    let Some(host) = strip_host_port(raw) else {
        return false;
    };
    if host.is_empty() {
        return false;
    }
    if host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host.eq_ignore_ascii_case("[::1]")
        || host.eq_ignore_ascii_case("::1")
        || host.eq_ignore_ascii_case("challenger.lukejudges.com")
    {
        return true;
    }
    if let Some(pub_host) = host_from_url(public_url) {
        if host.eq_ignore_ascii_case(pub_host) {
            return true;
        }
    }
    if !bind_ip.is_unspecified() {
        let unbracketed = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            if ip.to_canonical() == bind_ip.to_canonical() {
                return true;
            }
        }
    }
    false
}

/// Validates an HTTP `Origin` header against loopback, the configured bind IP, and
/// `challenger.lukejudges.com` / `public_url` to block cross-origin browser requests.
#[must_use]
pub fn is_allowed_origin(origin_header: &str, bind_ip: IpAddr, public_url: &str) -> bool {
    let trimmed = origin_header.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("null")
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'@' | b'\\'))
    {
        return false;
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    // RFC 6454 Origin serializations have no path, query, or fragment.
    if rest.contains('/') {
        return false;
    }
    let Some(host) = strip_host_port(rest) else {
        return false;
    };
    if host.is_empty() {
        return false;
    }
    is_allowed_host(Some(host), bind_ip, public_url)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn check_bearer_auth(auth_header: Option<&str>, expected_token: &str) -> bool {
    let Some(raw) = auth_header else {
        return false;
    };
    let trimmed = raw.trim();
    let Some((scheme, token)) = trimmed.split_once(char::is_whitespace) else {
        return false;
    };
    scheme.eq_ignore_ascii_case("Bearer")
        && constant_time_eq(token.trim().as_bytes(), expected_token.as_bytes())
}

enum ReadOutcome {
    Eof,
    HeadersTooLarge,
    PayloadTooLarge,
    BadRequest(&'static str),
    NotImplemented(&'static str),
    Request {
        method: String,
        path: String,
        host: Option<String>,
        origin: Option<String>,
        content_type: Option<String>,
        authorization: Option<String>,
        body: Vec<u8>,
    },
}

async fn read_http_request(stream: &mut TcpStream) -> std::io::Result<ReadOutcome> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(ReadOutcome::Eof);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return Ok(ReadOutcome::HeadersTooLarge);
        }
    };

    let (method, path, content_len, host, origin, content_type, authorization) = {
        let Ok(header_str) = std::str::from_utf8(&buf[..header_end]) else {
            return Ok(ReadOutcome::BadRequest("invalid UTF-8 in headers"));
        };
        let mut lines = header_str.split("\r\n");
        let req_line = lines.next().unwrap_or("");
        if req_line.contains('\r') || req_line.contains('\n') {
            return Ok(ReadOutcome::BadRequest("bare CR/LF in request line"));
        }
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let raw_path = parts.next().unwrap_or("/");
        let path = raw_path.split('?').next().unwrap_or("/").to_owned();

        let mut content_len: usize = 0;
        let mut has_content_len = false;
        let mut host: Option<String> = None;
        let mut origin: Option<String> = None;
        let mut content_type: Option<String> = None;
        let mut authorization: Option<String> = None;
        for line in lines {
            if line.contains('\r') || line.contains('\n') {
                return Ok(ReadOutcome::BadRequest("bare CR/LF in header"));
            }
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                let v = v.trim();
                if k.eq_ignore_ascii_case("transfer-encoding") {
                    return Ok(ReadOutcome::NotImplemented(
                        "Transfer-Encoding not supported",
                    ));
                } else if k.eq_ignore_ascii_case("content-length") {
                    if has_content_len {
                        return Ok(ReadOutcome::BadRequest("duplicate Content-Length"));
                    }
                    has_content_len = true;
                    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                        return Ok(ReadOutcome::BadRequest("invalid Content-Length"));
                    }
                    content_len = match v.parse::<usize>() {
                        Ok(n) => n,
                        Err(_) => return Ok(ReadOutcome::BadRequest("invalid Content-Length")),
                    };
                } else if k.eq_ignore_ascii_case("host") {
                    if host.is_some() {
                        return Ok(ReadOutcome::BadRequest("duplicate Host"));
                    }
                    host = Some(v.to_owned());
                } else if k.eq_ignore_ascii_case("origin") {
                    if origin.is_some() {
                        return Ok(ReadOutcome::BadRequest("duplicate Origin"));
                    }
                    origin = Some(v.to_owned());
                } else if k.eq_ignore_ascii_case("content-type") {
                    if content_type.is_some() {
                        return Ok(ReadOutcome::BadRequest("duplicate Content-Type"));
                    }
                    content_type = Some(v.to_owned());
                } else if k.eq_ignore_ascii_case("authorization") {
                    if authorization.is_some() {
                        return Ok(ReadOutcome::BadRequest("duplicate Authorization"));
                    }
                    authorization = Some(v.to_owned());
                }
            }
        }
        (
            method,
            path,
            content_len,
            host,
            origin,
            content_type,
            authorization,
        )
    };
    if content_len > MAX_BODY_BYTES {
        return Ok(ReadOutcome::PayloadTooLarge);
    }

    let body_start = header_end + 4;
    let target_len = body_start.saturating_add(content_len);
    while buf.len() < target_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(ReadOutcome::BadRequest(
                "truncated request body (EOF before Content-Length)",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[body_start..target_len].to_vec();
    Ok(ReadOutcome::Request {
        method,
        path,
        host,
        origin,
        content_type,
        authorization,
        body,
    })
}

async fn handle_conn(
    mut stream: TcpStream,
    bound_ip: IpAddr,
    server: McpServer,
) -> std::io::Result<()> {
    let (method, path, host, origin, content_type, authorization, body) =
        match tokio::time::timeout(IO_TIMEOUT, read_http_request(&mut stream)).await {
            Ok(Ok(ReadOutcome::Request {
                method,
                path,
                host,
                origin,
                content_type,
                authorization,
                body,
            })) => (
                method,
                path,
                host,
                origin,
                content_type,
                authorization,
                body,
            ),
            Ok(Ok(ReadOutcome::Eof)) => return Ok(()),
            Ok(Ok(ReadOutcome::HeadersTooLarge)) => {
                write_response(
                    &mut stream,
                    431,
                    "Request Header Fields Too Large",
                    "application/json",
                    None,
                    br#"{"error":"headers_too_large"}"#,
                )
                .await?;
                return Ok(());
            }
            Ok(Ok(ReadOutcome::PayloadTooLarge)) => {
                write_response(
                    &mut stream,
                    413,
                    "Payload Too Large",
                    "application/json",
                    None,
                    br#"{"error":"payload_too_large"}"#,
                )
                .await?;
                return Ok(());
            }
            Ok(Ok(ReadOutcome::NotImplemented(msg))) => {
                let bytes =
                    serde_json::to_vec(&json!({ "error": "not_implemented", "message": msg }))
                        .unwrap_or_default();
                write_response(
                    &mut stream,
                    501,
                    "Not Implemented",
                    "application/json",
                    None,
                    &bytes,
                )
                .await?;
                return Ok(());
            }
            Ok(Ok(ReadOutcome::BadRequest(msg))) => {
                let bytes = serde_json::to_vec(&json!({ "error": "bad_request", "message": msg }))
                    .unwrap_or_default();
                write_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    "application/json",
                    None,
                    &bytes,
                )
                .await?;
                return Ok(());
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "request read timeout",
                ));
            }
        };
    let body = body.as_slice();

    if !is_allowed_host(host.as_deref(), bound_ip, server.public_url()) {
        write_response(
            &mut stream,
            403,
            "Forbidden",
            "application/json",
            None,
            br#"{"error":"forbidden_host"}"#,
        )
        .await?;
        return Ok(());
    }

    if let Some(ref orig) = origin {
        if !is_allowed_origin(orig, bound_ip, server.public_url()) {
            write_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json",
                None,
                br#"{"error":"forbidden_origin"}"#,
            )
            .await?;
            return Ok(());
        }
    }
    let allowed_origin = origin.as_deref();

    if method == "OPTIONS" {
        write_cors_preflight(&mut stream, allowed_origin).await?;
        return Ok(());
    }

    let is_post_tool_route = method == "POST" && (path == "/mcp" || path.starts_with("/tools/"));
    if is_post_tool_route {
        let is_json = content_type.as_deref().is_some_and(|ct| {
            ct.trim()
                .to_ascii_lowercase()
                .starts_with("application/json")
        });
        if !is_json {
            write_response(
                &mut stream,
                415,
                "Unsupported Media Type",
                "application/json",
                allowed_origin,
                br#"{"error":"unsupported_media_type","message":"Content-Type must start with application/json"}"#,
            )
            .await?;
            return Ok(());
        }

        let env_token = std::env::var("CHALLENGER_MCP_AUTH_TOKEN")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let expected_token = server.auth_token().or(env_token.as_deref());
        if let Some(expected) = expected_token {
            if !check_bearer_auth(authorization.as_deref(), expected) {
                write_response(
                    &mut stream,
                    401,
                    "Unauthorized",
                    "application/json",
                    allowed_origin,
                    br#"{"error":"unauthorized"}"#,
                )
                .await?;
                return Ok(());
            }
        }
    }

    match (method.as_str(), path.as_str()) {
        ("GET", "/health") => {
            write_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                allowed_origin,
                br#"{"status":"ok","service":"challenger-mcp"}"#,
            )
            .await?;
        }
        ("GET", "/openapi.json") => {
            let spec = build_openapi_spec(server.public_url());
            let bytes = serde_json::to_vec_pretty(&spec).unwrap_or_default();
            write_response(
                &mut stream,
                200,
                "OK",
                "application/json; charset=utf-8",
                allowed_origin,
                &bytes,
            )
            .await?;
        }
        ("GET", "/.well-known/oauth-protected-resource") => {
            let meta = json!({
                "resource": format!("{}/mcp", server.public_url().trim_end_matches('/')),
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["xrpl:read", "xrpl:simulate", "xrpl:sandbox"],
                "resource_documentation": "https://github.com/LJ-XRPL/challenger"
            });
            let bytes = serde_json::to_vec_pretty(&meta).unwrap_or_default();
            write_response(
                &mut stream,
                200,
                "OK",
                "application/json; charset=utf-8",
                allowed_origin,
                &bytes,
            )
            .await?;
        }
        ("GET", "/mcp") => {
            let info = json!({
                "service": "challenger-xrpl-mcp",
                "protocol": "MCP Streamable HTTP",
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "endpoint": "POST /mcp",
                "openapi": "/openapi.json",
                "tools": tool_definitions().iter().filter_map(|t| t.get("name").and_then(Value::as_str)).collect::<Vec<_>>()
            });
            let bytes = serde_json::to_vec_pretty(&info).unwrap_or_default();
            write_response(
                &mut stream,
                200,
                "OK",
                "application/json; charset=utf-8",
                allowed_origin,
                &bytes,
            )
            .await?;
        }
        ("POST", "/mcp") => {
            let Ok(msg) = serde_json::from_slice::<Value>(body) else {
                write_response(&mut stream, 400, "Bad Request", "application/json", allowed_origin, br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}"#).await?;
                return Ok(());
            };
            match server.handle_message(msg).await {
                Some(reply) => {
                    let bytes = serde_json::to_vec(&reply).unwrap_or_default();
                    write_response(
                        &mut stream,
                        200,
                        "OK",
                        "application/json; charset=utf-8",
                        allowed_origin,
                        &bytes,
                    )
                    .await?;
                }
                None => {
                    write_response(
                        &mut stream,
                        202,
                        "Accepted",
                        "application/json",
                        allowed_origin,
                        b"",
                    )
                    .await?;
                }
            }
        }
        ("POST", p) if p.starts_with("/tools/") => {
            // Direct REST convenience route for OpenAI Custom GPT Actions (`POST /tools/<name>`)
            let tool_name = p.trim_start_matches("/tools/");
            let args: Value = if body.is_empty() {
                json!({})
            } else {
                match serde_json::from_slice(body) {
                    Ok(v) => v,
                    Err(e) => {
                        let bytes = serde_json::to_vec(&json!({
                            "error": "bad_request",
                            "message": format!("malformed JSON body: {e}")
                        }))
                        .unwrap_or_default();
                        write_response(
                            &mut stream,
                            400,
                            "Bad Request",
                            "application/json; charset=utf-8",
                            allowed_origin,
                            &bytes,
                        )
                        .await?;
                        return Ok(());
                    }
                }
            };
            match server.call_tool(tool_name, &args).await {
                Ok(data) => {
                    let bytes = serde_json::to_vec(&data).unwrap_or_default();
                    write_response(
                        &mut stream,
                        200,
                        "OK",
                        "application/json; charset=utf-8",
                        allowed_origin,
                        &bytes,
                    )
                    .await?;
                }
                Err(err) => {
                    let bytes = serde_json::to_vec(&json!({ "error": err })).unwrap_or_default();
                    write_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        allowed_origin,
                        &bytes,
                    )
                    .await?;
                }
            }
        }
        _ => {
            write_response(
                &mut stream,
                404,
                "Not Found",
                "application/json",
                allowed_origin,
                br#"{"error":"not_found"}"#,
            )
            .await?;
        }
    }
    Ok(())
}

/// Builds an OpenAPI 3.1.0 schema exposing all Challenger tools for ChatGPT Custom GPT Actions.
#[must_use]
pub fn build_openapi_spec(public_url: &str) -> Value {
    let mut paths = serde_json::Map::new();
    for tool in tool_definitions() {
        let Some(name) = tool.get("name").and_then(Value::as_str) else {
            continue;
        };
        let desc = tool
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("");
        let title = tool
            .get("annotations")
            .and_then(|a| a.get("title"))
            .and_then(Value::as_str)
            .unwrap_or(desc);
        let schema = tool
            .get("inputSchema")
            .cloned()
            .unwrap_or_else(|| json!({ "type": "object" }));
        paths.insert(
            format!("/tools/{name}"),
            json!({
                "post": {
                    "operationId": name,
                    "summary": title,
                    "description": desc,
                    "x-openai-isConsequential": false,
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": { "schema": schema }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "Structured XRPL tool output",
                            "content": { "application/json": { "schema": { "type": "object" } } }
                        }
                    }
                }
            }),
        );
    }

    let base = public_url.trim_end_matches('/');
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Challenger AI-Native XRPL Node",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Verified XRPL Mainnet reads, in-process Rust tx simulation, ephemeral Mainnet-fork sandboxes, and key-free signing handoff. Never requires private keys or broadcasts live transactions.",
            "license": {
                "name": "MIT",
                "url": "https://github.com/LJ-XRPL/challenger/blob/main/LICENSE"
            }
        },
        "externalDocs": {
            "description": "Challenger AI / MCP Setup Guide",
            "url": format!("{base}/ai")
        },
        "servers": [{ "url": base }],
        "paths": paths
    })
}

async fn write_cors_preflight(
    stream: &mut TcpStream,
    allowed_origin: Option<&str>,
) -> std::io::Result<()> {
    let cors_origin = match allowed_origin {
        Some(orig) => format!("Access-Control-Allow-Origin: {orig}\r\nVary: Origin\r\n"),
        None => String::new(),
    };
    let resp = format!(
        "HTTP/1.1 204 No Content\r\n\
         {cors_origin}\
         Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version\r\n\
         Access-Control-Max-Age: 86400\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\r\n"
    );
    tokio::time::timeout(WRITE_TIMEOUT, async {
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "write timeout"))?
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    allowed_origin: Option<&str>,
    body: &[u8],
) -> std::io::Result<()> {
    let cors_origin = match allowed_origin {
        Some(orig) => format!("Access-Control-Allow-Origin: {orig}\r\nVary: Origin\r\n"),
        None => String::new(),
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         {cors_origin}\
         Access-Control-Allow-Headers: Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    tokio::time::timeout(WRITE_TIMEOUT, async {
        stream.write_all(head.as_bytes()).await?;
        if !body.is_empty() {
            stream.write_all(body).await?;
        }
        stream.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "write timeout"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn http_rejects_duplicate_auth_truncated_body_malformed_tools_json_and_unauth_nonloopback(
    ) {
        let nonloopback: SocketAddr = "192.0.2.1:0".parse().unwrap();
        if std::env::var_os("CHALLENGER_MCP_AUTH_TOKEN").is_none()
            && std::env::var_os("CHALLENGER_MCP_ALLOW_UNAUTH_NONLOOPBACK").is_none()
        {
            let err = serve_http(
                nonloopback,
                McpServer::new(None, "https://challenger.lukejudges.com".into()),
            )
            .await
            .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        }

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let srv = McpServer::new(None, "https://challenger.lukejudges.com".into())
            .with_auth_token(Some("tok-123".into()));
        let handle = tokio::spawn(serve_http(addr, srv));
        tokio::time::sleep(Duration::from_millis(25)).await;

        async fn send_half_close(addr: SocketAddr, raw: &str) -> String {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(raw.as_bytes()).await.unwrap();
            s.shutdown().await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            String::from_utf8(out).unwrap()
        }

        // 1. Duplicate Authorization header -> 400
        let r_dup_auth = send_half_close(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nAuthorization: Bearer tok-123\r\nAuthorization: Bearer other\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                addr.port()
            ),
        )
        .await;
        assert!(r_dup_auth.starts_with("HTTP/1.1 400"), "{r_dup_auth}");

        // 2. Truncated body (EOF before Content-Length) -> 400
        let r_trunc = send_half_close(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nAuthorization: Bearer tok-123\r\nContent-Length: 50\r\nConnection: close\r\n\r\n{{\"a\":1}}",
                addr.port()
            ),
        )
        .await;
        assert!(r_trunc.starts_with("HTTP/1.1 400"), "{r_trunc}");

        // 3. Malformed JSON in POST /tools/<name> -> 400 (not 200 with {})
        let bad_json = "{not-valid-json";
        let r_bad_json = send_half_close(
            addr,
            &format!(
                "POST /tools/xrpl_mesh_join_guide HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nAuthorization: Bearer tok-123\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_json}",
                addr.port(),
                bad_json.len()
            ),
        )
        .await;
        assert!(r_bad_json.starts_with("HTTP/1.1 400"), "{r_bad_json}");

        handle.abort();
    }
}
