//! Zero-dependency Streamable HTTP MCP server (`POST /mcp`), OpenAPI 3.1 schema (`/openapi.json`),
//! and OAuth 2.1 Protected Resource metadata for Claude.ai, ChatGPT Connectors, and Custom GPTs.

use std::net::SocketAddr;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::mcp::{tool_definitions, McpServer, MCP_PROTOCOL_VERSION};

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Serves Streamable HTTP MCP + OpenAPI 3.1 on `bind_addr`.
pub async fn serve_http(bind_addr: SocketAddr, server: McpServer) -> std::io::Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    tracing::info!(addr = %listener.local_addr()?, "challenger-mcp HTTP server listening");
    loop {
        let (stream, _peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let srv = server.clone();
        tokio::spawn(async move {
            let _ = handle_conn(stream, srv).await;
        });
    }
}

async fn handle_conn(mut stream: TcpStream, server: McpServer) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout"))??;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            write_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                "application/json",
                br#"{"error":"headers_too_large"}"#,
            )
            .await?;
            return Ok(());
        }
    };

    let (method, path, content_len) = {
        let header_str = std::str::from_utf8(&buf[..header_end]).unwrap_or("");
        let mut lines = header_str.lines();
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let raw_path = parts.next().unwrap_or("/");
        let path = raw_path.split('?').next().unwrap_or("/").to_owned();

        let mut content_len: usize = 0;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        (method, path, content_len)
    };
    if content_len > MAX_BODY_BYTES {
        write_response(
            &mut stream,
            413,
            "Payload Too Large",
            "application/json",
            br#"{"error":"payload_too_large"}"#,
        )
        .await?;
        return Ok(());
    }

    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "body timeout"))??;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = &buf[body_start..buf.len().min(body_start + content_len)];

    if method == "OPTIONS" {
        write_cors_preflight(&mut stream).await?;
        return Ok(());
    }

    match (method.as_str(), path.as_str()) {
        ("GET", "/health") => {
            write_response(
                &mut stream,
                200,
                "OK",
                "application/json",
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
                &bytes,
            )
            .await?;
        }
        ("POST", "/mcp") => {
            let Ok(msg) = serde_json::from_slice::<Value>(body) else {
                write_response(&mut stream, 400, "Bad Request", "application/json", br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}"#).await?;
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
                        &bytes,
                    )
                    .await?;
                }
                None => {
                    write_response(&mut stream, 202, "Accepted", "application/json", b"").await?;
                }
            }
        }
        ("POST", p) if p.starts_with("/tools/") => {
            // Direct REST convenience route for OpenAI Custom GPT Actions (`POST /tools/<name>`)
            let tool_name = p.trim_start_matches("/tools/");
            let args: Value = if body.is_empty() {
                json!({})
            } else {
                serde_json::from_slice(body).unwrap_or_else(|_| json!({}))
            };
            match server.call_tool(tool_name, &args).await {
                Ok(data) => {
                    let bytes = serde_json::to_vec(&data).unwrap_or_default();
                    write_response(
                        &mut stream,
                        200,
                        "OK",
                        "application/json; charset=utf-8",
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

async fn write_cors_preflight(stream: &mut TcpStream) -> std::io::Result<()> {
    let resp = concat!(
        "HTTP/1.1 204 No Content\r\n",
        "Access-Control-Allow-Origin: *\r\n",
        "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n",
        "Access-Control-Allow-Headers: Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version\r\n",
        "Access-Control-Max-Age: 86400\r\n",
        "Content-Length: 0\r\n",
        "Connection: close\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Headers: Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}
