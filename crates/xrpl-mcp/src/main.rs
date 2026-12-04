//! `challenger-mcp` — AI-native Model Context Protocol (MCP) server for Challenger XRPL nodes.

use std::net::SocketAddr;
use std::process::ExitCode;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tracing_subscriber::EnvFilter;

use xrpl_mcp::http::serve_http;
use xrpl_mcp::mcp::McpServer;
use xrpl_mcp::rpc_client::RpcClient;

struct Args {
    http: Option<SocketAddr>,
    rpc_url: String,
    public_url: String,
    auth_token: Option<String>,
}

fn parse_args() -> Result<Args, String> {
    let mut stdio = false;
    let mut http: Option<SocketAddr> = None;
    let mut rpc_url =
        std::env::var("CHALLENGER_RPC_URL").unwrap_or_else(|_| "http://127.0.0.1:5005".to_owned());
    let mut public_url = std::env::var("CHALLENGER_PUBLIC_URL")
        .unwrap_or_else(|_| "https://challenger.lukejudges.com".to_owned());
    let mut auth_token = std::env::var("CHALLENGER_MCP_AUTH_TOKEN")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "challenger-mcp {} — AI-native MCP server for Challenger XRPL\n\n\
                     USAGE:\n  challenger-mcp --stdio [--rpc http://127.0.0.1:5005]\n  \
                     challenger-mcp --http 127.0.0.1:5094 [--rpc http://127.0.0.1:5098] [--public-url https://...]\n\n\
                     OPTIONS:\n  \
                       --stdio                 Run newline-delimited JSON-RPC MCP over stdin/stdout (Claude Desktop, Claude Code, Cursor)\n  \
                       --http <ADDR:PORT>      Run Streamable HTTP MCP (/mcp) + OpenAPI (/openapi.json) server\n  \
                       --rpc <URL>             Backing Challenger/xrpld HTTP JSON-RPC URL (default: http://127.0.0.1:5005)\n  \
                       --public-url <URL>      Public base URL advertised in OpenAPI & OAuth metadata\n  \
                       --auth-token <TOKEN>    Optional Bearer token required on HTTP POST endpoints (or CHALLENGER_MCP_AUTH_TOKEN)\n  \
                       --version               Print version and exit",
                    env!("CARGO_PKG_VERSION")
                );
                std::process::exit(0);
            }
            "--version" => {
                println!("challenger-mcp {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--stdio" => stdio = true,
            "--http" => {
                let val = iter.next().ok_or("missing address after --http")?;
                http = Some(
                    val.parse::<SocketAddr>()
                        .map_err(|e| format!("invalid --http address `{val}`: {e}"))?,
                );
            }
            "--rpc" => {
                rpc_url = iter.next().ok_or("missing URL after --rpc")?;
            }
            "--public-url" => {
                public_url = iter.next().ok_or("missing URL after --public-url")?;
            }
            "--auth-token" => {
                let val = iter.next().ok_or("missing token after --auth-token")?;
                auth_token = Some(val.trim().to_owned()).filter(|s| !s.is_empty());
            }
            other => return Err(format!("unknown argument `{other}` (use --help)")),
        }
    }

    if !stdio && http.is_none() {
        let _ = stdio;
    }

    Ok(Args {
        http,
        rpc_url,
        public_url,
        auth_token,
    })
}

async fn run_stdio(server: McpServer) -> std::io::Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin).lines();

    while let Some(line) = reader.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                let mut out = serde_json::to_vec(&err).unwrap_or_default();
                out.push(b'\n');
                stdout.write_all(&out).await?;
                stdout.flush().await?;
                continue;
            }
        };
        if let Some(reply) = server.handle_message(msg).await {
            let mut out = serde_json::to_vec(&reply).unwrap_or_default();
            out.push(b'\n');
            stdout.write_all(&out).await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("challenger-mcp error: {e}");
            return ExitCode::from(2);
        }
    };

    // Always log to stderr so stdout stays strictly clean for stdio MCP JSON-RPC frames.
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();

    let rpc = match RpcClient::new(&args.rpc_url) {
        Ok(c) => Some(c),
        Err(e) => {
            eprintln!("challenger-mcp error: {e}");
            return ExitCode::from(2);
        }
    };

    let server = McpServer::new(rpc, args.public_url).with_auth_token(args.auth_token);

    if let Some(addr) = args.http {
        if let Err(e) = serve_http(addr, server).await {
            eprintln!("challenger-mcp HTTP server error: {e}");
            return ExitCode::from(1);
        }
    } else if let Err(e) = run_stdio(server).await {
        eprintln!("challenger-mcp stdio error: {e}");
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}
