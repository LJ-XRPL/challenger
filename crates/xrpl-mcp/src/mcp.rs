//! Model Context Protocol (MCP 2025-03-26) JSON-RPC 2.0 handler for Challenger.

use std::sync::Arc;

use serde_json::{json, Value};
use tokio::sync::Semaphore;

use crate::rpc_client::RpcClient;
use crate::sandbox::{
    fetch_live_tip, prepare_tx_sync, simulate_tx_sync, LiveTip, SandboxManager, MAX_EXEC_TXS,
    MAX_FUND_ACCOUNTS,
};

/// Supported MCP protocol version.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

const MAX_BLOCKING_OPS: usize = 16;

/// Shared state backing both stdio and Streamable HTTP MCP transports.
#[derive(Debug, Clone)]
pub struct McpServer {
    rpc: Option<RpcClient>,
    sandboxes: Arc<SandboxManager>,
    blocking_semaphore: Arc<Semaphore>,
    public_url: String,
    auth_token: Option<String>,
}

impl McpServer {
    /// Creates a new [`McpServer`] connected to an optional backing Challenger/`xrpld` RPC endpoint.
    #[must_use]
    pub fn new(rpc: Option<RpcClient>, public_url: String) -> Self {
        Self {
            rpc,
            sandboxes: Arc::new(SandboxManager::new()),
            blocking_semaphore: Arc::new(Semaphore::new(MAX_BLOCKING_OPS)),
            public_url,
            auth_token: None,
        }
    }

    /// Configures an optional Bearer token required on HTTP tool endpoints (`POST /mcp`, `POST /tools/*`).
    #[must_use]
    pub fn with_auth_token(mut self, auth_token: Option<String>) -> Self {
        self.auth_token = auth_token
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        self
    }

    /// Returns the configured optional Bearer authentication token, if any.
    #[must_use]
    pub fn auth_token(&self) -> Option<&str> {
        self.auth_token.as_deref()
    }

    /// Returns the configured public URL (used in OpenAPI / OAuth discovery metadata).
    #[must_use]
    pub fn public_url(&self) -> &str {
        &self.public_url
    }

    /// Dispatches a single MCP JSON-RPC 2.0 message. Returns `None` for notifications.
    pub async fn handle_message(&self, msg: Value) -> Option<Value> {
        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

        // JSON-RPC notifications have no `id` and expect no reply.
        if id.is_none() || method.starts_with("notifications/") {
            return None;
        }
        let id = id.unwrap_or(Value::Null);

        let result = match method {
            "initialize" => Ok(json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false },
                    "prompts": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "challenger-xrpl-mcp",
                    "title": "Challenger XRPL Node",
                    "version": env!("CARGO_PKG_VERSION"),
                },
                "instructions": "Challenger AI-native XRPL Mainnet node (100% key-free: never asks for seeds or broadcasts live transactions). Always cite the validated ledger sequence/hash on reads, convert XRP to drops (1 XRP = 1,000,000 drops) when building transactions, dry-run via xrpl_simulate_tx (local or native XLS-69 RPC) or an ephemeral Mainnet fork (xrpl_sandbox_*) before calling xrpl_prepare_tx, and present balance diffs + exact TER codes clearly. If the user asks you to set up a Challenger Mesh relay, call `xrpl_mesh_join_guide` (zero-port-forward Cloudflare Tunnel mode by default): if you have a real local shell on the user's own computer (Claude Code, Cursor, Codex, Antigravity), inspect their environment, confirm, launch, and verify with `xrpl_mesh_relay_health` and `xrpl_mesh_status`; if you are running in a cloud chat or temporary sandbox (Claude.ai, ChatGPT), DO NOT try to run the relay in your cloud container—give the user the 1-line copy-paste command from `cloud_chat_fallback` for their OS and offer to verify their `https://*.trycloudflare.com` URL live once they paste it back."
            })),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": tool_definitions() })),
            "tools/call" => self.handle_tool_call(&params).await,
            "resources/list" => Ok(json!({ "resources": resource_definitions() })),
            "resources/read" => self.handle_resource_read(&params).await,
            "prompts/list" => Ok(json!({ "prompts": prompt_definitions() })),
            "prompts/get" => handle_prompt_get(&params),
            _ => Err((-32601, format!("Method not found: {method}"))),
        };

        Some(match result {
            Ok(val) => json!({ "jsonrpc": "2.0", "id": id, "result": val }),
            Err((code, message)) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": code, "message": message }
            }),
        })
    }

    async fn handle_tool_call(&self, params: &Value) -> Result<Value, (i32, String)> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| (-32602, "missing tool `name`".to_owned()))?;
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let outcome = self.call_tool(name, &args).await;
        match outcome {
            Ok(data) => {
                let text = serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string());
                Ok(json!({
                    "content": [{ "type": "text", "text": text }],
                    "structuredContent": data,
                    "isError": false
                }))
            }
            Err(err_msg) => Ok(json!({
                "content": [{ "type": "text", "text": err_msg }],
                "isError": true
            })),
        }
    }

    /// Executes an MCP tool by name and returns structured JSON.
    pub async fn call_tool(&self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "xrpl_network_status" => self.tool_network_status().await,
            "xrpl_account_summary" => self.tool_account_summary(args).await,
            "xrpl_orderbook" => self.tool_orderbook(args).await,
            "xrpl_explain_tx" => self.tool_explain_tx(args).await,
            "xrpl_simulate_tx" => self.tool_simulate_tx(args).await,
            "xrpl_sandbox_create" => self.tool_sandbox_create(args).await,
            "xrpl_sandbox_exec" => self.tool_sandbox_exec(args).await,
            "xrpl_sandbox_inspect" => self.tool_sandbox_inspect(args).await,
            "xrpl_sandbox_drop" => self.tool_sandbox_drop(args).await,
            "xrpl_prepare_tx" => self.tool_prepare_tx(args).await,
            "xrpl_ledger" => self.tool_ledger(args).await,
            "xrpl_ledger_entry" => self.tool_ledger_entry(args).await,
            "xrpl_pay_resolve" => self.tool_pay_resolve(args).await,
            "xrpl_pay_directory" => self.tool_pay_directory(args).await,
            "xrpl_pay_prepare" => self.tool_pay_prepare(args).await,
            "xrpl_mesh_status" => crate::mesh::tool_mesh_status(args).await,
            "xrpl_mesh_relay_health" => crate::mesh::tool_mesh_relay_health(args).await,
            "xrpl_mesh_join_guide" => crate::mesh::tool_mesh_join_guide(args),
            "xrpl_submit_preflight" => {
                crate::mesh::tool_submit_preflight(self.rpc.as_ref(), args).await
            }
            "xrpl_account_history" => self.tool_account_history(args).await,
            "xrpl_amm_info" => self.tool_amm_info(args).await,
            "xrpl_validator_perf" => crate::mesh::tool_validator_perf(args).await,
            "xrpl_verify_proof" => crate::mesh::tool_verify_proof(args).await,
            "xrpl_path_find" => self.tool_path_find(args).await,
            "xrpl_account_nfts" => self.tool_account_nfts(args).await,
            "xrpl_nft_offers" => self.tool_nft_offers(args).await,
            "xrpl_vault_info" => self.tool_vault_info(args).await,
            "xrpl_oracle_get" => self.tool_oracle_get(args).await,
            "xrpl_account_query" => self.tool_account_query(args).await,
            "xrpl_lakehouse_status" => crate::mesh::tool_lakehouse_status(args).await,
            "xrpl_lakehouse_ledger" => crate::mesh::tool_lakehouse_ledger(args).await,
            "xrpl_policy_check" => self.tool_policy_check(args).await,
            "xrpl_channel_prepare" => self.tool_channel_prepare(args).await,
            "xrpl_escrow_prepare" => self.tool_escrow_prepare(args).await,
            _ => Err(format!("unknown tool `{name}`")),
        }
    }

    fn require_rpc(&self) -> Result<&RpcClient, String> {
        self.rpc
            .as_ref()
            .ok_or_else(|| "no backing XRPL RPC endpoint configured".to_owned())
    }

    async fn tool_network_status(&self) -> Result<Value, String> {
        let rpc = self.require_rpc()?;
        let info = rpc
            .call("server_info", json!({}))
            .await
            .map_err(|e| e.to_string())?;
        let fee = rpc.call("fee", json!({})).await.ok();
        let node = info.get("info").cloned().unwrap_or(info);
        let vl = node.get("validated_ledger").cloned().unwrap_or(Value::Null);
        Ok(json!({
            "build_version": node.get("build_version"),
            "network_id": node.get("network_id"),
            "server_state": node.get("server_state"),
            "peers": node.get("peers"),
            "quorum": node.get("validation_quorum").or_else(|| node.get("quorum")),
            "uptime_seconds": node.get("uptime"),
            "complete_ledgers": node.get("complete_ledgers"),
            "validated_ledger": {
                "seq": vl.get("seq"),
                "hash": vl.get("hash"),
                "age_seconds": vl.get("age"),
                "base_fee_xrp": vl.get("base_fee_xrp"),
                "reserve_base_xrp": vl.get("reserve_base_xrp"),
                "reserve_inc_xrp": vl.get("reserve_inc_xrp"),
            },
            "fee_drops": fee.as_ref().and_then(|f| f.get("drops")).cloned(),
        }))
    }

    async fn tool_account_summary(&self, args: &Value) -> Result<Value, String> {
        let rpc = self.require_rpc()?;
        let account = args
            .get("account")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required parameter `account`".to_owned())?;
        let include_lines = args
            .get("include_lines")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let include_objects = args
            .get("include_objects")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let info = rpc
            .call(
                "account_info",
                json!({ "account": account, "ledger_index": "validated" }),
            )
            .await
            .map_err(|e| e.to_string())?;
        let ad = info.get("account_data").cloned().unwrap_or(Value::Null);
        let balance_drops: u64 = ad
            .get("Balance")
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let lines = if include_lines {
            rpc.call(
                "account_lines",
                json!({ "account": account, "ledger_index": "validated", "limit": 50 }),
            )
            .await
            .ok()
            .and_then(|r| r.get("lines").cloned())
        } else {
            None
        };

        let objects = if include_objects {
            rpc.call(
                "account_objects",
                json!({ "account": account, "ledger_index": "validated", "limit": 50 }),
            )
            .await
            .ok()
            .and_then(|r| r.get("account_objects").cloned())
        } else {
            None
        };

        Ok(json!({
            "account": account,
            "balance_xrp": balance_drops as f64 / 1_000_000.0,
            "balance_drops": balance_drops,
            "sequence": ad.get("Sequence"),
            "owner_count": ad.get("OwnerCount"),
            "flags": ad.get("Flags"),
            "domain": ad.get("Domain"),
            "trustlines": lines,
            "account_objects": objects,
            "provenance": {
                "ledger_index": info.get("ledger_index"),
                "ledger_hash": info.get("ledger_hash"),
                "validated": info.get("validated"),
            }
        }))
    }

    async fn tool_orderbook(&self, args: &Value) -> Result<Value, String> {
        let rpc = self.require_rpc()?;
        let taker_pays = args
            .get("taker_pays")
            .ok_or_else(|| "missing `taker_pays` issue object".to_owned())?;
        let taker_gets = args
            .get("taker_gets")
            .ok_or_else(|| "missing `taker_gets` issue object".to_owned())?;
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(20)
            .min(100);

        let res = rpc
            .call(
                "book_offers",
                json!({
                    "taker_pays": taker_pays,
                    "taker_gets": taker_gets,
                    "ledger_index": "validated",
                    "limit": limit,
                }),
            )
            .await
            .map_err(|e| e.to_string())?;

        Ok(json!({
            "taker_pays": taker_pays,
            "taker_gets": taker_gets,
            "offer_count": res.get("offers").and_then(Value::as_array).map_or(0, Vec::len),
            "offers": res.get("offers"),
            "provenance": {
                "ledger_index": res.get("ledger_index"),
                "ledger_hash": res.get("ledger_hash"),
                "validated": res.get("validated"),
            }
        }))
    }

    async fn tool_explain_tx(&self, args: &Value) -> Result<Value, String> {
        let rpc = self.require_rpc()?;
        let hash = args
            .get("tx_hash")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required parameter `tx_hash`".to_owned())?;
        let res = rpc
            .call("tx", json!({ "transaction": hash, "binary": false }))
            .await
            .map_err(|e| e.to_string())?;
        Ok(build_explain_tx_output(hash, res))
    }

    async fn resolve_tip(&self) -> Result<LiveTip, String> {
        if let Some(rpc) = &self.rpc {
            fetch_live_tip(rpc).await
        } else {
            Ok(LiveTip::default())
        }
    }

    async fn run_blocking<F, T>(&self, label: &'static str, f: F) -> Result<T, String>
    where
        F: FnOnce() -> Result<T, String> + Send + 'static,
        T: Send + 'static,
    {
        let permit = Arc::clone(&self.blocking_semaphore)
            .try_acquire_owned()
            .map_err(|_| {
                format!(
                    "server busy: too many concurrent blocking operations (limit {MAX_BLOCKING_OPS})"
                )
            })?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f()
        })
        .await
        .map_err(|e| format!("{label} task join error: {e}"))?
    }

    async fn tool_simulate_tx(&self, args: &Value) -> Result<Value, String> {
        let mut tx_json = args
            .get("tx_json")
            .cloned()
            .ok_or_else(|| "missing required parameter `tx_json`".to_owned())?;
        crate::policy::reject_forbidden_secrets(&tx_json)?;
        let mode = args
            .get("mode")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_else(|| "local".to_owned());

        if mode == "rpc" || (mode == "auto" && self.rpc.is_some()) {
            if let Some(rpc) = self.rpc.as_ref() {
                match rpc
                    .call(
                        "simulate",
                        json!({ "tx_json": tx_json, "ledger_index": "validated" }),
                    )
                    .await
                {
                    Ok(res) => {
                        let engine_result = res
                            .get("engine_result")
                            .or_else(|| res.pointer("/meta/TransactionResult"))
                            .and_then(Value::as_str);
                        let ok = res.get("error").is_none()
                            && res.get("status").and_then(Value::as_str) != Some("error")
                            && engine_result == Some("tesSUCCESS");
                        return Ok(json!({
                            "simulated_ok": ok,
                            "engine_result": engine_result,
                            "simulation_mode": "rpc_xls69",
                            "result": res,
                        }));
                    }
                    Err(e) if mode == "rpc" => return Err(e.to_string()),
                    Err(_) => {
                        // In `auto` mode, gracefully fall back to in-process simulation.
                    }
                }
            } else if mode == "rpc" {
                return Err("mode `rpc` requires a backing XRPL RPC endpoint".to_owned());
            }
        }

        if args.get("allow_high_fee").and_then(Value::as_bool) == Some(true) {
            if let Some(m) = tx_json.as_object_mut() {
                m.insert("allow_high_fee".to_owned(), Value::Bool(true));
            }
        }
        let tip = self.resolve_tip().await?;
        let rpc = self.rpc.clone();
        self.run_blocking("simulation", move || {
            simulate_tx_sync(rpc, &tip, &tx_json, None)
        })
        .await
    }

    async fn tool_sandbox_create(&self, args: &Value) -> Result<Value, String> {
        let mut fund_accounts = Vec::new();
        match args.get("fund_accounts") {
            None | Some(Value::Null) => {}
            Some(Value::Array(arr)) => {
                if arr.len() > MAX_FUND_ACCOUNTS {
                    return Err(format!(
                        "fund_accounts exceeds maximum of {MAX_FUND_ACCOUNTS} entries per create call"
                    ));
                }
                for (idx, item) in arr.iter().enumerate() {
                    let Some(obj) = item.as_object() else {
                        return Err(format!("fund_accounts[{idx}] must be a JSON object"));
                    };
                    let addr = match obj.get("account") {
                        None | Some(Value::Null) => None,
                        Some(Value::String(s)) => Some(s.clone()),
                        Some(_) => {
                            return Err(format!("fund_accounts[{idx}].account must be a string"));
                        }
                    };
                    let xrp = match obj.get("xrp") {
                        None => 1000,
                        Some(v) => {
                            let amount = v.as_u64().ok_or_else(|| {
                                format!(
                                    "fund_accounts[{idx}].xrp must be a positive integer (>= 1)"
                                )
                            })?;
                            if amount < 1 {
                                return Err(format!("fund_accounts[{idx}].xrp must be at least 1"));
                            }
                            amount
                        }
                    };
                    fund_accounts.push((addr, xrp));
                }
            }
            Some(_) => {
                return Err("`fund_accounts` must be an array".to_owned());
            }
        }
        let quantum = match args.get("quantum") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err("`quantum` must be a boolean".to_owned()),
        };
        let tip = self.resolve_tip().await?;
        let sandboxes = Arc::clone(&self.sandboxes);
        let rpc = self.rpc.clone();
        self.run_blocking("sandbox create", move || {
            sandboxes.create(rpc, tip, &fund_accounts, quantum)
        })
        .await
    }

    async fn tool_sandbox_exec(&self, args: &Value) -> Result<Value, String> {
        let sandbox_id = args
            .get("sandbox_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required parameter `sandbox_id`".to_owned())?
            .to_owned();
        let txs = if let Some(arr) = args.get("txs").and_then(Value::as_array) {
            if arr.len() > MAX_EXEC_TXS {
                return Err(format!(
                    "txs exceeds maximum of {MAX_EXEC_TXS} entries per exec call"
                ));
            }
            arr.clone()
        } else if let Some(single) = args.get("tx_json") {
            vec![single.clone()]
        } else {
            return Err("provide `txs` (array) or `tx_json` (object)".to_owned());
        };
        for tx in &txs {
            crate::policy::reject_forbidden_secrets(tx)?;
        }
        let advance_ledger = args
            .get("advance_ledger")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let sandboxes = Arc::clone(&self.sandboxes);
        self.run_blocking("sandbox exec", move || {
            sandboxes.exec(&sandbox_id, &txs, advance_ledger)
        })
        .await
    }

    async fn tool_sandbox_inspect(&self, args: &Value) -> Result<Value, String> {
        let sandbox_id = args
            .get("sandbox_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required parameter `sandbox_id`".to_owned())?
            .to_owned();
        let account = args
            .get("account")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required parameter `account`".to_owned())?
            .to_owned();
        let sandboxes = Arc::clone(&self.sandboxes);
        self.run_blocking("sandbox inspect", move || {
            sandboxes.inspect(&sandbox_id, &account)
        })
        .await
    }

    async fn tool_sandbox_drop(&self, args: &Value) -> Result<Value, String> {
        let sandbox_id = args
            .get("sandbox_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required parameter `sandbox_id`".to_owned())?
            .to_owned();
        let sandboxes = Arc::clone(&self.sandboxes);
        self.run_blocking("sandbox drop", move || sandboxes.drop_sandbox(&sandbox_id))
            .await
    }

    async fn tool_prepare_tx(&self, args: &Value) -> Result<Value, String> {
        let mut tx_json = args
            .get("tx_json")
            .cloned()
            .ok_or_else(|| "missing required parameter `tx_json`".to_owned())?;
        crate::policy::reject_forbidden_secrets(&tx_json)?;
        if args.get("allow_high_fee").and_then(Value::as_bool) == Some(true) {
            if let Some(m) = tx_json.as_object_mut() {
                m.insert("allow_high_fee".to_owned(), Value::Bool(true));
            }
        }
        let tip = self.resolve_tip().await?;
        let rpc = self.rpc.clone();
        self.run_blocking("prepare_tx", move || {
            prepare_tx_sync(rpc, &tip, &tx_json, None)
        })
        .await
    }

    async fn tool_ledger(&self, args: &Value) -> Result<Value, String> {
        let rpc = self.require_rpc()?;
        let mut req = json!({});
        if let Some(lh) = args.get("ledger_hash").and_then(Value::as_str) {
            req["ledger_hash"] = Value::String(lh.trim().to_owned());
        } else if let Some(li) = args.get("ledger_index") {
            req["ledger_index"] = li.clone();
        } else {
            req["ledger_index"] = Value::String("validated".to_owned());
        }
        rpc.call("ledger", req).await.map_err(|e| e.to_string())
    }

    async fn tool_ledger_entry(&self, args: &Value) -> Result<Value, String> {
        let rpc = self.require_rpc()?;
        let index = args
            .get("index")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| {
                "parameter `index` must be a 64-char hex SHAMap state keylet".to_owned()
            })?;
        let mut req = json!({
            "index": index.to_ascii_uppercase(),
            "ledger_index": args.get("ledger_index").cloned().unwrap_or_else(|| json!("validated")),
        });
        if args.get("binary").and_then(Value::as_bool) == Some(true) {
            req["binary"] = Value::Bool(true);
        }
        rpc.call("ledger_entry", req)
            .await
            .map_err(|e| e.to_string())
    }

    async fn pay_api_get(&self, path: &str) -> Result<Value, String> {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;
        let base = std::env::var("CHALLENGER_PAY_API_BASE")
            .unwrap_or_else(|_| "http://127.0.0.1:5093".to_owned());
        let stripped = base
            .trim()
            .strip_prefix("http://")
            .ok_or_else(|| "CHALLENGER_PAY_API_BASE must be an http:// loopback URL".to_owned())?;
        let raw_hp = stripped.split('/').next().unwrap_or(stripped).trim();
        let host_port = if let Ok(sock) = raw_hp.parse::<std::net::SocketAddr>() {
            if !sock.ip().is_loopback() {
                return Err(format!(
                    "refusing non-loopback CHALLENGER_PAY_API_BASE '{raw_hp}'"
                ));
            }
            raw_hp.to_owned()
        } else if let Some((h, p)) = raw_hp.rsplit_once(':') {
            if h.eq_ignore_ascii_case("localhost")
                && !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_digit())
            {
                format!("127.0.0.1:{p}")
            } else {
                return Err(format!(
                    "refusing non-loopback CHALLENGER_PAY_API_BASE '{raw_hp}'"
                ));
            }
        } else {
            return Err(format!("invalid CHALLENGER_PAY_API_BASE '{raw_hp}'"));
        };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        );
        let raw = tokio::time::timeout(Duration::from_secs(10), async {
            let mut stream = TcpStream::connect(&host_port).await.map_err(|e| {
                format!("failed to connect to Challenger Pay directory {host_port}: {e}")
            })?;
            stream
                .write_all(req.as_bytes())
                .await
                .map_err(|e| format!("directory write failed: {e}"))?;
            let mut buf = Vec::new();
            stream
                .take(512 * 1024)
                .read_to_end(&mut buf)
                .await
                .map_err(|e| format!("directory read failed: {e}"))?;
            Ok::<Vec<u8>, String>(buf)
        })
        .await
        .map_err(|_| format!("Challenger Pay directory {host_port} timed out after 10s"))??;
        let text = String::from_utf8_lossy(&raw);
        let (head, body) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| "malformed HTTP response from directory".to_owned())?;
        let status_line = head.lines().next().unwrap_or("");
        if !(status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200")) {
            return Err(format!("directory returned non-200 status: {status_line}"));
        }
        serde_json::from_str(body).map_err(|e| format!("invalid JSON from directory: {e}"))
    }

    async fn tool_pay_resolve(&self, args: &Value) -> Result<Value, String> {
        self.resolve_pay_handle_internal(args, true).await
    }

    async fn resolve_pay_handle_internal(
        &self,
        args: &Value,
        check_funded: bool,
    ) -> Result<Value, String> {
        let raw_handle = args.get("handle").and_then(Value::as_str);
        let raw_addr = args.get("address").and_then(Value::as_str);
        let (query_path, expected_handle, expected_addr) = if let Some(h) = raw_handle {
            let clean = xrpl_light_core::pay::normalize_handle(h)?;
            (
                format!("/api/light/pay/resolve?handle={clean}"),
                Some(clean),
                None,
            )
        } else if let Some(a) = raw_addr {
            let trimmed = a.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err("invalid XRPL `address`".to_owned());
            }
            (
                format!("/api/light/pay/resolve?address={trimmed}"),
                None,
                Some(trimmed.to_owned()),
            )
        } else {
            return Err("provide `handle` or `address`".to_owned());
        };
        let resp = self.pay_api_get(&query_path).await?;
        if resp.get("found").and_then(Value::as_bool) != Some(true) {
            return Ok(json!({ "ok": true, "found": false, "account": null }));
        }
        let acct = resp
            .get("account")
            .ok_or_else(|| "missing account in directory response".to_owned())?;
        let handle = acct.get("handle").and_then(Value::as_str).unwrap_or("");
        let address = acct.get("address").and_then(Value::as_str).unwrap_or("");
        let pub_key_hex = acct
            .get("pub_key_hex")
            .and_then(Value::as_str)
            .unwrap_or("");
        let sig_hex = acct.get("sig_hex").and_then(Value::as_str).unwrap_or("");
        let ts = acct.get("timestamp").and_then(Value::as_u64).unwrap_or(0);
        if let Some(exp) = expected_handle.as_deref() {
            let returned = xrpl_light_core::pay::normalize_handle(handle)?;
            if returned != exp {
                return Err(format!(
                    "SECURITY ALERT: directory returned @{returned} instead of @{exp}"
                ));
            }
        }
        if let Some(exp_addr) = expected_addr.as_deref() {
            if address != exp_addr {
                return Err(format!(
                    "SECURITY ALERT: directory returned {address} instead of {exp_addr}"
                ));
            }
        }
        let sig_ok =
            xrpl_light_core::pay::verify_handle_claim(pub_key_hex, address, handle, ts, sig_hex)?;
        if !sig_ok {
            return Err(format!(
                "SECURITY ALERT: invalid Ed25519 claim signature for @{handle}"
            ));
        }
        let funded = if check_funded {
            if let Ok(rpc) = self.require_rpc() {
                rpc.call(
                    "account_info",
                    json!({ "account": address, "ledger_index": "validated" }),
                )
                .await
                .ok()
                .and_then(|v| v.get("account_data").cloned())
                .is_some()
            } else {
                false
            }
        } else {
            false
        };
        Ok(json!({
            "ok": true,
            "found": true,
            "verified_ed25519": true,
            "funded": funded,
            "account": {
                "handle": handle,
                "address": address,
                "pub_key_hex": pub_key_hex,
                "timestamp": ts,
            }
        }))
    }

    async fn tool_pay_directory(&self, args: &Value) -> Result<Value, String> {
        let q = args
            .get("q")
            .and_then(Value::as_str)
            .map(|s| {
                s.trim()
                    .trim_start_matches('@')
                    .to_ascii_lowercase()
                    .chars()
                    .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
                    .take(24)
                    .collect::<String>()
            })
            .unwrap_or_default();
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(20)
            .clamp(1, 50);
        let resp = self
            .pay_api_get(&format!("/api/light/pay/directory?q={q}&limit={limit}"))
            .await?;
        let mut verified = Vec::new();
        if let Some(arr) = resp.get("accounts").and_then(Value::as_array) {
            for a in arr {
                let h = a.get("handle").and_then(Value::as_str).unwrap_or("");
                let addr = a.get("address").and_then(Value::as_str).unwrap_or("");
                let pk = a.get("pub_key_hex").and_then(Value::as_str).unwrap_or("");
                let sig = a.get("sig_hex").and_then(Value::as_str).unwrap_or("");
                let ts = a.get("timestamp").and_then(Value::as_u64).unwrap_or(0);
                if xrpl_light_core::pay::verify_handle_claim(pk, addr, h, ts, sig).unwrap_or(false)
                {
                    verified.push(json!({
                        "handle": h,
                        "address": addr,
                        "verified_ed25519": true,
                    }));
                }
            }
        }
        Ok(json!({ "ok": true, "count": verified.len(), "accounts": verified }))
    }

    async fn tool_pay_prepare(&self, args: &Value) -> Result<Value, String> {
        let from = args
            .get("from_account")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing required parameter `from_account`".to_owned())?;
        let to_handle = args
            .get("to_handle")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required parameter `to_handle`".to_owned())?;
        let amount_xrp = args
            .get("amount_xrp")
            .and_then(Value::as_str)
            .map(str::trim)
            .ok_or_else(|| {
                "missing required parameter `amount_xrp` (string, e.g. \"5\")".to_owned()
            })?;
        // Parse XRP to drops strictly (max 6 decimals, > 0)
        let mut parts = amount_xrp.split('.');
        let w_str = parts.next().unwrap_or("");
        let f_str = parts.next().unwrap_or("");
        if parts.next().is_some()
            || w_str.is_empty()
            || !w_str.bytes().all(|b| b.is_ascii_digit())
            || !f_str.bytes().all(|b| b.is_ascii_digit())
            || f_str.len() > 6
        {
            return Err(
                "invalid `amount_xrp` (expected positive decimal with up to 6 fractional digits)"
                    .to_owned(),
            );
        }
        let whole: u64 = w_str
            .parse()
            .map_err(|_| "amount_xrp overflow".to_owned())?;
        let mut padded = f_str.to_owned();
        while padded.len() < 6 {
            padded.push('0');
        }
        let frac: u64 = padded.parse().unwrap_or(0);
        let drops = whole
            .checked_mul(1_000_000)
            .and_then(|v| v.checked_add(frac))
            .filter(|&d| d > 0)
            .ok_or_else(|| "amount_xrp must be > 0".to_owned())?;

        let resolved = self
            .resolve_pay_handle_internal(&json!({ "handle": to_handle }), false)
            .await?;
        if resolved.get("found").and_then(Value::as_bool) != Some(true) {
            return Err(format!(
                "recipient @{to_handle} is not registered on Challenger Pay"
            ));
        }
        let dest = resolved
            .pointer("/account/address")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing resolved address".to_owned())?
            .to_owned();
        let clean_handle = resolved
            .pointer("/account/handle")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if dest == from {
            return Err("self-payments are not allowed".to_owned());
        }
        let memo = args
            .get("memo")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut tx_json = json!({
            "TransactionType": "Payment",
            "Account": from,
            "Destination": dest,
            "Amount": drops.to_string(),
            "Flags": 0,
        });
        if let Some(m) = memo {
            if m.len() > xrpl_light_core::pay::MAX_PAY_MEMO_BYTES {
                return Err("memo exceeds 256 bytes".to_owned());
            }
            tx_json["Memos"] = json!([{
                "Memo": {
                    "MemoType": hex::encode_upper(b"text/plain"),
                    "MemoData": hex::encode_upper(m.as_bytes()),
                }
            }]);
        }
        let tip = self.resolve_tip().await?;
        let rpc = self.rpc.clone();
        let mut prepared = self
            .run_blocking("pay_prepare", move || {
                prepare_tx_sync(rpc, &tip, &tx_json, None)
            })
            .await?;
        let mut handoff_url =
            format!("https://light.lukejudges.com/?pay=%40{clean_handle}&amount={amount_xrp}");
        if let Some(m) = memo {
            let encoded_m: String = m
                .bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                        (b as char).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect();
            handoff_url.push_str("&memo=");
            handoff_url.push_str(&encoded_m);
        }
        if let Some(obj) = prepared.as_object_mut() {
            obj.insert("to_handle".to_owned(), json!(format!("@{clean_handle}")));
            obj.insert("verified_ed25519".to_owned(), json!(true));
            obj.insert("challenger_pay_url".to_owned(), json!(handoff_url));
        }
        Ok(prepared)
    }

    async fn tool_account_history(&self, args: &Value) -> Result<Value, String> {
        let rpc = self.require_rpc()?;
        let account = args
            .get("account")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing required parameter `account`".to_owned())?;
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(20)
            .clamp(1, 100);

        let mut params = json!({
            "account": account,
            "limit": limit,
        });
        if let Some(obj) = params.as_object_mut() {
            if let Some(min_l) = args.get("ledger_index_min").and_then(Value::as_i64) {
                obj.insert("ledger_index_min".to_owned(), json!(min_l));
            }
            if let Some(max_l) = args.get("ledger_index_max").and_then(Value::as_i64) {
                obj.insert("ledger_index_max".to_owned(), json!(max_l));
            }
            if let Some(fwd) = args.get("forward").and_then(Value::as_bool) {
                obj.insert("forward".to_owned(), json!(fwd));
            }
            if let Some(marker) = args.get("marker").filter(|v| !v.is_null()) {
                obj.insert("marker".to_owned(), marker.clone());
            }
        }

        let res = rpc
            .call("account_tx", params)
            .await
            .map_err(|e| e.to_string())?;

        let mut txs = Vec::new();
        if let Some(arr) = res.get("transactions").and_then(Value::as_array) {
            for entry in arr {
                let tx = entry
                    .get("tx")
                    .or_else(|| entry.get("tx_json"))
                    .unwrap_or(&Value::Null);
                let meta = entry
                    .get("meta")
                    .or_else(|| entry.get("metaData"))
                    .unwrap_or(&Value::Null);
                let fee_drops = tx
                    .get("Fee")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<u64>().ok());
                txs.push(json!({
                    "tx_hash": tx.get("hash").or_else(|| entry.get("hash")),
                    "tx_type": tx.get("TransactionType"),
                    "ledger_index": tx.get("ledger_index").or_else(|| entry.get("ledger_index")),
                    "date": tx.get("date").or_else(|| entry.get("close_time_iso")),
                    "result": meta.get("TransactionResult"),
                    "fee_drops": fee_drops,
                    "account": tx.get("Account"),
                    "destination": tx.get("Destination"),
                    "amount": tx.get("Amount").or_else(|| tx.get("DeliverMax")),
                    "validated": entry.get("validated").and_then(Value::as_bool).unwrap_or(false),
                }));
            }
        }

        Ok(json!({
            "account": res.get("account").and_then(Value::as_str).unwrap_or(account),
            "ledger_index_min": res.get("ledger_index_min"),
            "ledger_index_max": res.get("ledger_index_max"),
            "count": txs.len(),
            "transactions": txs,
            "marker": res.get("marker"),
        }))
    }

    async fn tool_amm_info(&self, args: &Value) -> Result<Value, String> {
        let rpc = self.require_rpc()?;
        let normalize_asset = |v: &Value, name: &str| -> Result<Value, String> {
            if let Some(s) = v.as_str() {
                if s.trim().eq_ignore_ascii_case("xrp") {
                    return Ok(json!({ "currency": "XRP" }));
                }
                return Err(format!(
                    "`{name}` string must be \"XRP\" (or pass {{\"currency\",\"issuer\"}})"
                ));
            }
            if v.is_object() {
                return Ok(v.clone());
            }
            Err(format!(
                "invalid `{name}`: expected \"XRP\" or {{\"currency\",\"issuer\"}}"
            ))
        };

        let asset_val = args
            .get("asset")
            .ok_or_else(|| "missing required parameter `asset`".to_owned())?;
        let asset2_val = args
            .get("asset2")
            .ok_or_else(|| "missing required parameter `asset2`".to_owned())?;
        let asset = normalize_asset(asset_val, "asset")?;
        let asset2 = normalize_asset(asset2_val, "asset2")?;

        let mut params = json!({
            "asset": asset,
            "asset2": asset2,
            "ledger_index": "validated",
        });
        if let Some(amm_acct) = args
            .get("amm_account")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(obj) = params.as_object_mut() {
                obj.insert("amm_account".to_owned(), json!(amm_acct));
            }
        }

        let res = rpc
            .call("amm_info", params)
            .await
            .map_err(|e| e.to_string())?;
        let amm = res.get("amm").unwrap_or(&Value::Null);
        let trading_fee = amm.get("trading_fee").and_then(Value::as_u64);
        let trading_fee_bps = trading_fee.map(|tf| tf as f64 / 10.0);

        Ok(json!({
            "account": amm.get("account"),
            "amount": amm.get("amount"),
            "amount2": amm.get("amount2"),
            "lp_token": amm.get("lp_token"),
            "trading_fee": trading_fee,
            "trading_fee_bps": trading_fee_bps,
            "auction_slot": amm.get("auction_slot"),
            "vote_slots": amm.get("vote_slots"),
            "asset_frozen": amm.get("asset_frozen"),
            "asset2_frozen": amm.get("asset2_frozen"),
            "ledger_index": res.get("ledger_index").or_else(|| res.get("ledger_current_index")),
            "validated": res.get("validated"),
        }))
    }

    async fn tool_path_find(&self, args: &Value) -> Result<Value, String> {
        let rpc = self.require_rpc()?;
        let source_account = args
            .get("source_account")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing required parameter `source_account`".to_owned())?;
        let destination_account = args
            .get("destination_account")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing required parameter `destination_account`".to_owned())?;
        let destination_amount = args
            .get("destination_amount")
            .ok_or_else(|| "missing required parameter `destination_amount`".to_owned())?;

        let mut params = json!({
            "source_account": source_account,
            "destination_account": destination_account,
            "destination_amount": destination_amount,
            "ledger_index": "validated",
        });
        if let Some(obj) = params.as_object_mut() {
            if let Some(sm) = args.get("send_max").filter(|v| !v.is_null()) {
                obj.insert("send_max".to_owned(), sm.clone());
            }
            if let Some(sc) = args.get("source_currencies").filter(|v| v.is_array()) {
                obj.insert("source_currencies".to_owned(), sc.clone());
            }
            if let Some(dom) = args
                .get("domain")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                obj.insert("domain".to_owned(), json!(dom));
            }
        }

        let res = rpc
            .call("ripple_path_find", params)
            .await
            .map_err(|e| e.to_string())?;
        Ok(json!({
            "source_account": source_account,
            "destination_account": destination_account,
            "destination_amount": destination_amount,
            "alternatives_count": res.get("alternatives").and_then(Value::as_array).map_or(0, Vec::len),
            "alternatives": res.get("alternatives"),
            "destination_currencies": res.get("destination_currencies"),
            "full_reply": res.get("full_reply"),
            "ledger_index": res.get("ledger_index").or_else(|| res.get("ledger_current_index")),
            "validated": res.get("validated"),
        }))
    }

    async fn tool_account_nfts(&self, args: &Value) -> Result<Value, String> {
        let rpc = self.require_rpc()?;
        let account = args
            .get("account")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing required parameter `account`".to_owned())?;
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(50)
            .clamp(1, 400);

        let mut params = json!({
            "account": account,
            "ledger_index": "validated",
            "limit": limit,
        });
        if let Some(marker) = args.get("marker").filter(|v| !v.is_null()) {
            if let Some(obj) = params.as_object_mut() {
                obj.insert("marker".to_owned(), marker.clone());
            }
        }

        let res = rpc
            .call("account_nfts", params)
            .await
            .map_err(|e| e.to_string())?;
        let nfts = res
            .get("account_nfts")
            .cloned()
            .unwrap_or_else(|| json!([]));
        Ok(json!({
            "account": account,
            "count": nfts.as_array().map_or(0, Vec::len),
            "account_nfts": nfts,
            "marker": res.get("marker"),
            "ledger_index": res.get("ledger_index"),
            "validated": res.get("validated"),
        }))
    }

    async fn tool_nft_offers(&self, args: &Value) -> Result<Value, String> {
        let rpc = self.require_rpc()?;
        let nft_id = args
            .get("nft_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing required parameter `nft_id` (64-hex NFTokenID)".to_owned())?;
        let side = args
            .get("side")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_else(|| "both".to_owned());
        if !matches!(side.as_str(), "both" | "buy" | "sell") {
            return Err("`side` must be \"both\", \"buy\", or \"sell\"".to_owned());
        }
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(50)
            .clamp(1, 200);
        let params = json!({
            "nft_id": nft_id,
            "ledger_index": "validated",
            "limit": limit,
        });

        let buy = if side == "both" || side == "buy" {
            rpc.call("nft_buy_offers", params.clone())
                .await
                .ok()
                .and_then(|r| r.get("offers").cloned())
        } else {
            None
        };
        let sell = if side == "both" || side == "sell" {
            rpc.call("nft_sell_offers", params)
                .await
                .ok()
                .and_then(|r| r.get("offers").cloned())
        } else {
            None
        };

        Ok(json!({
            "nft_id": nft_id,
            "side": side,
            "buy_offers": buy,
            "sell_offers": sell,
        }))
    }

    async fn tool_vault_info(&self, args: &Value) -> Result<Value, String> {
        let rpc = self.require_rpc()?;
        let mut params = json!({ "ledger_index": "validated" });
        if let Some(obj) = params.as_object_mut() {
            if let Some(vid) = args
                .get("vault_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                obj.insert("vault_id".to_owned(), json!(vid));
            } else {
                let owner = args
                    .get("owner")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        "provide either `vault_id` (64-hex) or both `owner` and `seq`".to_owned()
                    })?;
                let seq = args
                    .get("seq")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "missing `seq` (vault owner creation sequence)".to_owned())?;
                obj.insert("owner".to_owned(), json!(owner));
                obj.insert("seq".to_owned(), json!(seq));
            }
        }
        rpc.call("vault_info", params)
            .await
            .map_err(|e| e.to_string())
    }

    async fn tool_oracle_get(&self, args: &Value) -> Result<Value, String> {
        let rpc = self.require_rpc()?;
        let account = args
            .get("account")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing required parameter `account`".to_owned())?;
        let doc_id = args
            .get("oracle_document_id")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing required integer parameter `oracle_document_id`".to_owned())?;

        rpc.call(
            "oracle_get",
            json!({
                "account": account,
                "oracle_document_id": doc_id,
                "ledger_index": "validated",
            }),
        )
        .await
        .map_err(|e| e.to_string())
    }

    async fn tool_account_query(&self, args: &Value) -> Result<Value, String> {
        let rpc = self.require_rpc()?;
        let query = args
            .get("query")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .ok_or_else(|| {
                "missing required parameter `query` (`offers`, `channels`, `currencies`, `gateway_balances`, `deposit_authorized`, or `noripple_check`)".to_owned()
            })?;

        let (method, params) = match query.as_str() {
            "offers" => {
                let account = args
                    .get("account")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "missing required parameter `account`".to_owned())?;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(50)
                    .clamp(1, 400);
                (
                    "account_offers",
                    json!({ "account": account, "ledger_index": "validated", "limit": limit }),
                )
            }
            "channels" => {
                let account = args
                    .get("account")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "missing required parameter `account`".to_owned())?;
                let mut p = json!({ "account": account, "ledger_index": "validated" });
                if let Some(dst) = args
                    .get("destination_account")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if let Some(o) = p.as_object_mut() {
                        o.insert("destination_account".to_owned(), json!(dst));
                    }
                }
                ("account_channels", p)
            }
            "currencies" => {
                let account = args
                    .get("account")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "missing required parameter `account`".to_owned())?;
                (
                    "account_currencies",
                    json!({ "account": account, "ledger_index": "validated" }),
                )
            }
            "gateway_balances" => {
                let account = args
                    .get("account")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "missing required parameter `account`".to_owned())?;
                let mut p = json!({ "account": account, "ledger_index": "validated" });
                if let Some(hw) = args.get("hotwallet").filter(|v| !v.is_null()) {
                    if let Some(o) = p.as_object_mut() {
                        o.insert("hotwallet".to_owned(), hw.clone());
                    }
                }
                ("gateway_balances", p)
            }
            "deposit_authorized" => {
                let src = args
                    .get("source_account")
                    .or_else(|| args.get("account"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "missing `source_account` (or `account`)".to_owned())?;
                let dst = args
                    .get("destination_account")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "missing `destination_account`".to_owned())?;
                (
                    "deposit_authorized",
                    json!({
                        "source_account": src,
                        "destination_account": dst,
                        "ledger_index": "validated",
                    }),
                )
            }
            "noripple_check" => {
                let account = args
                    .get("account")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "missing required parameter `account`".to_owned())?;
                let role = args
                    .get("role")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_else(|| "user".to_owned());
                if role != "user" && role != "gateway" {
                    return Err("`role` must be \"user\" or \"gateway\"".to_owned());
                }
                (
                    "noripple_check",
                    json!({
                        "account": account,
                        "role": role,
                        "ledger_index": "validated",
                    }),
                )
            }
            other => {
                return Err(format!(
                    "unsupported `query` `{other}`: expected offers, channels, currencies, gateway_balances, deposit_authorized, or noripple_check"
                ));
            }
        };

        let res = rpc.call(method, params).await.map_err(|e| e.to_string())?;
        Ok(json!({
            "query": query,
            "rpc_method": method,
            "result": res,
        }))
    }

    async fn tool_policy_check(&self, args: &Value) -> Result<Value, String> {
        let tx_json = args
            .get("tx_json")
            .ok_or_else(|| "missing required parameter `tx_json`".to_owned())?;
        crate::policy::reject_forbidden_secrets(tx_json)?;
        let policy: crate::policy::AgentPolicy = match args.get("policy") {
            None | Some(Value::Null) => crate::policy::AgentPolicy::default(),
            Some(v) => serde_json::from_value(v.clone())
                .map_err(|e| format!("invalid `policy` configuration: {e}"))?,
        };
        let run_simulate = match args.get("run_simulate") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err("`run_simulate` must be a boolean".to_owned()),
        };

        let effective_sim: Option<Value> = if run_simulate {
            if let Some(rpc) = self.rpc.as_ref() {
                match rpc
                    .call(
                        "simulate",
                        json!({ "tx_json": tx_json, "ledger_index": "validated" }),
                    )
                    .await
                {
                    Ok(res) => {
                        let engine_result = res
                            .get("engine_result")
                            .or_else(|| res.pointer("/meta/TransactionResult"))
                            .and_then(Value::as_str);
                        let ok = res.get("error").is_none()
                            && res.get("status").and_then(Value::as_str) != Some("error")
                            && engine_result == Some("tesSUCCESS");
                        Some(json!({
                            "simulated_ok": ok,
                            "engine_result": engine_result,
                            "simulation_mode": "rpc_xls69",
                            "result": res,
                        }))
                    }
                    Err(e) => Some(json!({
                        "simulated_ok": false,
                        "engine_result": "rpc_error",
                        "error": e.to_string(),
                    })),
                }
            } else {
                let tip = self.resolve_tip().await?;
                let tx_clone = tx_json.clone();
                match self
                    .run_blocking("policy_simulate", move || {
                        simulate_tx_sync(None, &tip, &tx_clone, None)
                    })
                    .await
                {
                    Ok(mut sim) => {
                        let ok = sim.get("success").and_then(Value::as_bool) == Some(true)
                            && sim.get("engine_result").and_then(Value::as_str)
                                == Some("tesSUCCESS");
                        if let Some(obj) = sim.as_object_mut() {
                            obj.insert("simulated_ok".to_owned(), Value::Bool(ok));
                        }
                        Some(sim)
                    }
                    Err(e) => Some(json!({
                        "simulated_ok": false,
                        "engine_result": "simulation_error",
                        "error": e,
                    })),
                }
            }
        } else {
            args.get("sim_result").filter(|v| !v.is_null()).cloned()
        };

        let verdict = policy.evaluate(tx_json, effective_sim.as_ref());
        Ok(json!({
            "allowed": verdict.allowed,
            "reasons": verdict.reasons,
            "effective_xrp_drops": verdict.effective_xrp_drops,
            "fee_drops": verdict.fee_drops,
            "policy": policy,
            "simulation": effective_sim,
        }))
    }

    async fn tool_channel_prepare(&self, args: &Value) -> Result<Value, String> {
        let tx_json = crate::policy::build_channel_tx_json(args)?;
        let tip = self.resolve_tip().await?;
        let rpc = self.rpc.clone();
        self.run_blocking("channel_prepare", move || {
            prepare_tx_sync(rpc, &tip, &tx_json, None)
        })
        .await
    }

    async fn tool_escrow_prepare(&self, args: &Value) -> Result<Value, String> {
        let tx_json = crate::policy::build_escrow_tx_json(args)?;
        let tip = self.resolve_tip().await?;
        let rpc = self.rpc.clone();
        self.run_blocking("escrow_prepare", move || {
            prepare_tx_sync(rpc, &tip, &tx_json, None)
        })
        .await
    }

    async fn handle_resource_read(&self, params: &Value) -> Result<Value, (i32, String)> {
        let uri = params
            .get("uri")
            .and_then(Value::as_str)
            .ok_or_else(|| (-32602, "missing resource `uri`".to_owned()))?;
        let data = match uri {
            "xrpl://mainnet/status" | "xrpl://mainnet/fees" | "xrpl://mainnet/tip" => {
                self.tool_network_status().await.map_err(|e| (-32000, e))?
            }
            _ => return Err((-32002, format!("unknown resource URI `{uri}`"))),
        };
        Ok(json!({
            "contents": [{
                "uri": uri,
                "mimeType": "application/json",
                "text": serde_json::to_string_pretty(&data).unwrap_or_default()
            }]
        }))
    }
}

/// Returns the JSON Schema definitions for all AI-native Challenger MCP tools.
#[must_use]
pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "xrpl_network_status",
            "description": "Get live XRPL network health, validated ledger tip, base/median fees, reserves, UNL quorum, and peer count from Challenger.",
            "annotations": {
                "title": "Check XRPL Network Status",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "xrpl_account_summary",
            "description": "Get a human-readable XRPL account summary (XRP balance, sequence, owner count, trustlines, and optional account objects) with validated ledger provenance.",
            "annotations": {
                "title": "Inspect XRPL Account",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "account": { "type": "string", "description": "Classic XRPL r-address (e.g. rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh)" },
                    "include_lines": { "type": "boolean", "default": true },
                    "include_objects": { "type": "boolean", "default": false }
                },
                "required": ["account"]
            }
        }),
        json!({
            "name": "xrpl_orderbook",
            "description": "Query live XRPL DEX order book offers for a currency pair at the validated ledger.",
            "annotations": {
                "title": "Query XRPL DEX Order Book",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "taker_pays": { "type": "object", "description": "Issue object, e.g. {\"currency\":\"XRP\"} or {\"currency\":\"USD\",\"issuer\":\"r...\"}" },
                    "taker_gets": { "type": "object", "description": "Issue object, e.g. {\"currency\":\"USD\",\"issuer\":\"r...\"}" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 20 }
                },
                "required": ["taker_pays", "taker_gets"]
            }
        }),
        json!({
            "name": "xrpl_explain_tx",
            "description": "Fetch and decode a validated XRPL transaction by hash, returning its type, accounts, fee, TER result, and delivered amount.",
            "annotations": {
                "title": "Explain XRPL Transaction",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_hash": { "type": "string", "description": "64-character hex transaction hash" }
                },
                "required": ["tx_hash"]
            }
        }),
        json!({
            "name": "xrpl_simulate_tx",
            "description": "Dry-run any unsigned XRPL transaction in-process using Challenger's Rust xrpl-tx-engine (or via the node's native lock-free XLS-69 `simulate` RPC when `mode: \"rpc\"` or `\"auto\"`). Returns exact TER result, fee, and before/after balance diffs without spending XRP or requiring private keys.",
            "annotations": {
                "title": "Simulate XRPL Transaction",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_json": { "type": "object", "description": "XRPL transaction JSON (TransactionType, Account, Destination, Amount, etc.). Fee and Sequence are auto-filled if omitted." },
                    "mode": {
                        "type": "string",
                        "enum": ["local", "rpc", "auto"],
                        "default": "local",
                        "description": "`local` runs in-process Rust xrpl-tx-engine, `rpc` calls node-native XLS-69 `simulate` directly on Bonneville, `auto` prefers node `simulate` and falls back to local."
                    }
                },
                "required": ["tx_json"]
            }
        }),
        json!({
            "name": "xrpl_sandbox_create",
            "description": "Create an ephemeral in-memory Mainnet-fork sandbox pinned to the live validated tip. Optionally mint test XRP into existing or newly generated test accounts so an LLM can run multi-step strategies safely.",
            "annotations": {
                "title": "Create Mainnet-Fork Sandbox",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "fund_accounts": {
                        "type": "array",
                        "description": "Optional list of accounts to fund with test XRP inside the fork (omit `account` to generate a fresh test r-address).",
                        "items": {
                            "type": "object",
                            "properties": {
                                "account": { "type": "string" },
                                "xrp": { "type": "integer", "minimum": 1, "default": 1000 }
                            }
                        }
                    },
                    "quantum": {
                        "type": "boolean",
                        "default": false,
                        "description": "Enable the post-quantum Quantum amendment (ML-DSA-44) inside this ephemeral Mainnet fork."
                    }
                }
            }
        }),
        json!({
            "name": "xrpl_sandbox_exec",
            "description": "Execute one or more XRPL transactions sequentially inside an ephemeral Mainnet-fork sandbox and inspect exact TER results and cumulative state diffs.",
            "annotations": {
                "title": "Execute Transaction in Sandbox",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "txs": { "type": "array", "items": { "type": "object" }, "description": "Ordered list of XRPL transaction JSON objects to execute." },
                    "tx_json": { "type": "object", "description": "Single XRPL transaction JSON (shorthand for 1-element `txs`)." },
                    "advance_ledger": { "type": "boolean", "default": true }
                },
                "required": ["sandbox_id"]
            }
        }),
        json!({
            "name": "xrpl_sandbox_inspect",
            "description": "Compare an account's current forked state inside a sandbox against its live Mainnet baseline.",
            "annotations": {
                "title": "Inspect Sandbox Account Diff",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" },
                    "account": { "type": "string" }
                },
                "required": ["sandbox_id", "account"]
            }
        }),
        json!({
            "name": "xrpl_sandbox_drop",
            "description": "Destroy an ephemeral Mainnet-fork sandbox immediately.",
            "annotations": {
                "title": "Drop Ephemeral Sandbox",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string" }
                },
                "required": ["sandbox_id"]
            }
        }),
        json!({
            "name": "xrpl_prepare_tx",
            "description": "Safely prepare a transaction for human wallet signing (Xaman, Crossmark, Ledger). Simulates the tx first, encodes the canonical unsigned binary blob and STX signing digest, and refuses any private key/seed input.",
            "annotations": {
                "title": "Prepare Unsigned Signing Payload",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_json": { "type": "object", "description": "Unsigned XRPL transaction JSON." },
                    "allow_high_fee": { "type": "boolean", "default": false, "description": "Explicitly allow Fee above 1 XRP (1,000,000 drops)." }
                },
                "required": ["tx_json"]
            }
        }),
        json!({
            "name": "xrpl_ledger",
            "description": "Fetch a validated XRPL ledger header by sequence, hash, or 'validated' (preserves Challenger Light SHAMap proof metadata when backed by challenger-light).",
            "annotations": { "title": "Fetch Validated Ledger Header", "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ledger_index": { "description": "Ledger sequence number or 'validated'." },
                    "ledger_hash": { "type": "string", "description": "64-char hex ledger hash." }
                }
            }
        }),
        json!({
            "name": "xrpl_ledger_entry",
            "description": "Fetch a verified XRPL ledger state entry by 64-char hex SHAMap keylet (parity with Challenger Light verify_state_proof).",
            "annotations": { "title": "Fetch Verified Ledger State Entry", "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "index": { "type": "string", "description": "64-char hex SHAMap state keylet." },
                    "ledger_index": { "description": "Optional ledger sequence or 'validated'." },
                    "binary": { "type": "boolean", "default": false }
                },
                "required": ["index"]
            }
        }),
        json!({
            "name": "xrpl_pay_resolve",
            "description": "Resolve a Challenger Pay @handle or r-address and cryptographically verify its Ed25519 handle claim locally.",
            "annotations": { "title": "Resolve & Verify Challenger Pay Handle", "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "handle": { "type": "string", "description": "Challenger Pay @handle (e.g. 'luke' or '@luke')." },
                    "address": { "type": "string", "description": "Optional XRPL r-address for reverse lookup." }
                }
            }
        }),
        json!({
            "name": "xrpl_pay_directory",
            "description": "Search the closed Challenger Pay @handle directory, returning only entries whose Ed25519 claim signatures verify locally.",
            "annotations": { "title": "Search Challenger Pay Directory", "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "q": { "type": "string", "description": "Optional handle prefix filter." },
                    "limit": { "type": "integer", "default": 20, "minimum": 1, "maximum": 50 }
                }
            }
        }),
        json!({
            "name": "xrpl_pay_prepare",
            "description": "Non-custodially prepare a locked pure-XRP Payment to a verified Challenger Pay @handle. Verifies the Ed25519 claim, rejects self-payments, caps fees, simulates, and returns an unsigned signing payload plus a Challenger Pay deep link.",
            "annotations": { "title": "Prepare Locked Pure-XRP P2P Payment", "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "from_account": { "type": "string", "description": "Sender XRPL r-address." },
                    "to_handle": { "type": "string", "description": "Recipient Challenger Pay @handle." },
                    "amount_xrp": { "type": "string", "description": "Amount in XRP (e.g. '5' or '1.25')." },
                    "memo": { "type": "string", "description": "Optional UTF-8 note (max 256 bytes)." }
                },
                "required": ["from_account", "to_handle", "amount_xrp"]
            }
        }),
        json!({
            "name": "xrpl_mesh_status",
            "description": "Fetch live Challenger Mesh fleet telemetry from network.json and Mini-Jev contextual-bandit router stats, returning aggregate health, client/proof/cache/hedge metrics, per-relay breakdown, and ranked routing candidates.",
            "annotations": {
                "title": "Check Challenger Mesh Fleet Status",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manifest_url": {
                        "type": "string",
                        "description": "Optional override for network.json manifest URL (default: https://challenger.lukejudges.com/network.json)."
                    },
                    "router_stats_url": {
                        "type": "string",
                        "description": "Optional override for Mini-Jev router stats URL (default: https://mesh.lukejudges.com/router/stats)."
                    }
                }
            }
        }),
        json!({
            "name": "xrpl_mesh_relay_health",
            "description": "Probe live /health telemetry from a Challenger Mesh core relay (eu, us-east, us-west, apac, gcc), all 5 core relays in parallel ('all'), or an SSRF-validated public https:// relay URL.",
            "annotations": {
                "title": "Probe Challenger Mesh Relay Health",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "relay": {
                        "type": "string",
                        "description": "Target relay key ('eu', 'us-east', 'us-west', 'apac', 'gcc', 'all') or a public https:// relay URL."
                    }
                },
                "required": ["relay"]
            }
        }),
        json!({
            "name": "xrpl_mesh_join_guide",
            "description": "Generate up-to-date zero-port-forward (Docker + Cloudflare Quick Tunnel or native `challenger-light --join-mesh`) and VPS relay setup commands, plus a step-by-step `agent_runbook` so a local AI agent can install, launch, and verify a Challenger Mesh relay for the user.",
            "annotations": {
                "title": "Get Challenger Mesh Relay Setup Guide",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "platform": {
                        "type": "string",
                        "enum": ["macos", "linux", "windows", "docker", "vps"],
                        "description": "Target platform ('macos', 'linux', 'windows', 'docker', or 'vps')."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["auto", "zero_port_docker", "native_light", "vps_domain"],
                        "description": "Relay deployment mode (default: zero-port-forward Cloudflare Tunnel for home machines, Caddy TLS for VPS)."
                    },
                    "domain": {
                        "type": "string",
                        "description": "Optional public HTTPS domain for VPS/custom-domain relays (not needed in zero-port-forward mode)."
                    },
                    "region": {
                        "type": "string",
                        "description": "Optional region label (e.g. community, eu-central, us-east, ap-southeast)."
                    },
                    "label": {
                        "type": "string",
                        "description": "Optional human-friendly relay label (e.g. 'My Mac Relay')."
                    }
                }
            }
        }),
        json!({
            "name": "xrpl_submit_preflight",
            "description": "Key-free pre-flight validator for a hex-encoded signed canonical XRPL tx_blob. Verifies canonical encoding, Ed25519/secp256k1 TxnSignature (or non-empty Signers), and live fee/LastLedgerSequence/Sequence/XRP balance checks without ever broadcasting.",
            "annotations": {
                "title": "Pre-Flight Validate Signed XRPL Transaction",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_blob": {
                        "type": "string",
                        "description": "Hex-encoded signed canonical XRPL transaction (max 7 KB)."
                    }
                },
                "required": ["tx_blob"]
            }
        }),
        json!({
            "name": "xrpl_account_history",
            "description": "Fetch an account's recent XRPL transaction history via account_tx, returning a clean summary list (tx_hash, tx_type, ledger_index, date, result, fee_drops, account, destination, amount, validated) with pagination marker.",
            "annotations": {
                "title": "Fetch XRPL Account History",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "account": { "type": "string", "description": "Classic XRPL r-address." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 20 },
                    "ledger_index_min": { "type": "integer", "description": "Optional minimum ledger sequence (-1 for earliest)." },
                    "ledger_index_max": { "type": "integer", "description": "Optional maximum ledger sequence (-1 for latest)." },
                    "forward": { "type": "boolean", "description": "If true, return oldest transactions first." },
                    "marker": { "description": "Optional pagination marker from a previous call." }
                },
                "required": ["account"]
            }
        }),
        json!({
            "name": "xrpl_amm_info",
            "description": "Query live XRPL AMM pool reserves, LP token supply, trading fee (and bps), auction slot, and vote slots for an asset pair.",
            "annotations": {
                "title": "Inspect XRPL AMM Pool",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "asset": {
                        "description": "First asset: \"XRP\" or {\"currency\":\"USD\",\"issuer\":\"r...\"}."
                    },
                    "asset2": {
                        "description": "Second asset: \"XRP\" or {\"currency\":\"USD\",\"issuer\":\"r...\"}."
                    },
                    "amm_account": {
                        "type": "string",
                        "description": "Optional AMM account r-address."
                    }
                },
                "required": ["asset", "asset2"]
            }
        }),
        json!({
            "name": "xrpl_validator_perf",
            "description": "Fetch Challenger Mainnet's live validator and Bonneville performance telemetry from live.json (server state, ledger seq, lag, close_ms, Bonneville apply_ms, 1h/24h agreement, Pitwall divergences, uptime).",
            "annotations": {
                "title": "Check Challenger Validator Performance",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "live_url": {
                        "type": "string",
                        "description": "Optional override for live.json URL (default: https://challenger.lukejudges.com/live.json)."
                    }
                }
            }
        }),
        json!({
            "name": "xrpl_verify_proof",
            "description": "Cryptographically verify a 16-way XRPL SHAMap Merkle proof in-process (zero trust) against a root_hash (account_hash or transaction_hash) and 64-hex key, returning the verified leaf payload.",
            "annotations": {
                "title": "Verify XRPL SHAMap Merkle Proof",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "root_hash": {
                        "type": "string",
                        "description": "64-hex root hash (account_hash or transaction_hash)."
                    },
                    "key": {
                        "type": "string",
                        "description": "64-hex leaf keylet or tx_hash."
                    },
                    "proof_nodes": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Array of hex-encoded serialized SHAMap wire proof nodes (leaf-to-root order)."
                    }
                },
                "required": ["root_hash", "key", "proof_nodes"]
            }
        }),
        json!({
            "name": "xrpl_path_find",
            "description": "Run lock-free DEX + AMM payment pathfinding (ripple_path_find) on Bonneville to find optimal cross-currency payment paths and source amounts.",
            "annotations": {
                "title": "Find XRPL Payment Paths",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source_account": { "type": "string", "description": "Sender classic r-address." },
                    "destination_account": { "type": "string", "description": "Recipient classic r-address." },
                    "destination_amount": {
                        "description": "Amount to deliver: XRP drops string (e.g. \"10000000\") or IOU object {\"currency\",\"issuer\",\"value\"}."
                    },
                    "send_max": {
                        "description": "Optional maximum source amount (XRP drops string or IOU object)."
                    },
                    "source_currencies": {
                        "type": "array",
                        "description": "Optional list of source currency descriptors to constrain pathfinding."
                    },
                    "domain": {
                        "type": "string",
                        "description": "Optional 64-hex Permissioned Domain ID."
                    }
                },
                "required": ["source_account", "destination_account", "destination_amount"]
            }
        }),
        json!({
            "name": "xrpl_account_nfts",
            "description": "List XLS-20 NFTs owned by an XRPL account via account_nfts.",
            "annotations": {
                "title": "List Account NFTs",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "account": { "type": "string", "description": "Classic XRPL r-address." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 400, "default": 50 },
                    "marker": { "description": "Optional pagination marker." }
                },
                "required": ["account"]
            }
        }),
        json!({
            "name": "xrpl_nft_offers",
            "description": "Fetch open XLS-20 NFT buy and/or sell offers for a 64-hex NFTokenID (nft_buy_offers / nft_sell_offers).",
            "annotations": {
                "title": "Inspect XRPL NFT Offers",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "nft_id": { "type": "string", "description": "64-char hex NFTokenID." },
                    "side": {
                        "type": "string",
                        "enum": ["both", "buy", "sell"],
                        "default": "both",
                        "description": "Which offer book(s) to query."
                    },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
                },
                "required": ["nft_id"]
            }
        }),
        json!({
            "name": "xrpl_vault_info",
            "description": "Inspect an XLS-65 Single Asset Vault on XRPL Mainnet by 64-hex vault_id or (owner + seq).",
            "annotations": {
                "title": "Inspect XLS-65 Vault",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "vault_id": { "type": "string", "description": "64-char hex Vault ledger entry ID." },
                    "owner": { "type": "string", "description": "Vault owner r-address (used with `seq` when `vault_id` is omitted)." },
                    "seq": { "type": "integer", "description": "Vault creation sequence number (used with `owner`)." }
                }
            }
        }),
        json!({
            "name": "xrpl_oracle_get",
            "description": "Fetch an on-chain XLS-47 XRPL Price Oracle document by provider account and oracle_document_id.",
            "annotations": {
                "title": "Query XRPL Price Oracle",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "account": { "type": "string", "description": "Oracle provider classic r-address." },
                    "oracle_document_id": { "type": "integer", "description": "Unsigned 32-bit OracleDocumentID." }
                },
                "required": ["account", "oracle_document_id"]
            }
        }),
        json!({
            "name": "xrpl_account_query",
            "description": "Run specialized Bonneville account/issuer RPCs: open DEX offers (`offers`), payment channels (`channels`), send/receive currencies (`currencies`), issuer obligations (`gateway_balances`), deposit pre-auth check (`deposit_authorized`), or NoRipple audit (`noripple_check`).",
            "annotations": {
                "title": "Query XRPL Account Details",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "enum": ["offers", "channels", "currencies", "gateway_balances", "deposit_authorized", "noripple_check"],
                        "description": "Which specialized RPC query to run."
                    },
                    "account": { "type": "string", "description": "Primary classic XRPL r-address (or source_account for deposit_authorized)." },
                    "source_account": { "type": "string", "description": "Sender r-address for `deposit_authorized`." },
                    "destination_account": { "type": "string", "description": "Destination r-address for `deposit_authorized` or optional filter for `channels`." },
                    "hotwallet": { "description": "Optional hotwallet r-address string or array of r-addresses for `gateway_balances`." },
                    "role": { "type": "string", "enum": ["user", "gateway"], "description": "Account role for `noripple_check` (default: 'user')." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 400, "default": 50 }
                },
                "required": ["query"]
            }
        }),
        json!({
            "name": "xrpl_lakehouse_status",
            "description": "Inspect Challenger Lakehouse (challenger-archive CHALPACK v3) full-history XRPL archive coverage, pack count, latest archived ledger, and zero-trust `--from-archive` mirror command.",
            "annotations": {
                "title": "Check Challenger Lakehouse Status",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manifest_url": {
                        "type": "string",
                        "description": "Optional SSRF-validated HTTPS override for manifest.json (default: https://archive.lukejudges.com/manifest.json)."
                    }
                }
            }
        }),
        json!({
            "name": "xrpl_lakehouse_ledger",
            "description": "Fetch an immutable historical XRPL Mainnet ledger (all the way back to genesis 32570) directly from the Challenger Lakehouse Cloudflare R2 edge (zero origin hops).",
            "annotations": {
                "title": "Fetch Historical Ledger from Lakehouse",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ledger_index": {
                        "type": "integer",
                        "minimum": 32570,
                        "description": "Historical XRPL Mainnet ledger sequence (>= 32570)."
                    },
                    "include_transactions": {
                        "type": "boolean",
                        "default": true,
                        "description": "Whether to include transaction blobs/metadata in the response."
                    },
                    "max_transactions": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 200,
                        "default": 50,
                        "description": "Maximum number of transactions to return (caps LLM context size)."
                    },
                    "archive_base_url": {
                        "type": "string",
                        "description": "Optional SSRF-validated HTTPS base URL override (default: https://mesh.lukejudges.com/archive/ledger)."
                    }
                },
                "required": ["ledger_index"]
            }
        }),
        json!({
            "name": "xrpl_policy_check",
            "description": "Evaluate a proposed XRPL transaction JSON against a fail-closed AgentPolicy (max XRP spend cap, max Fee cap, tx-type allowlist, destination allowlist/denylist, and simulation gate). Optionally runs live XLS-69 `simulate` RPC (or local engine) when `run_simulate: true`.",
            "annotations": {
                "title": "Evaluate Agent Transaction Policy",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tx_json": {
                        "type": "object",
                        "description": "Proposed unsigned XRPL transaction JSON (must include TransactionType, Account, numeric Fee, and numeric Amount where applicable)."
                    },
                    "policy": {
                        "type": "object",
                        "description": "Optional AgentPolicy overrides (defaults: 100 XRP cap, 0.1 XRP fee cap, safe tx subset, require_simulation: true).",
                        "properties": {
                            "max_xrp_per_tx_drops": { "type": "integer", "minimum": 0 },
                            "max_fee_drops": { "type": "integer", "minimum": 0 },
                            "allowed_tx_types": { "type": "array", "items": { "type": "string" } },
                            "allowed_destinations": { "type": "array", "items": { "type": "string" } },
                            "blocked_destinations": { "type": "array", "items": { "type": "string" } },
                            "require_simulation": { "type": "boolean", "default": true }
                        }
                    },
                    "sim_result": {
                        "type": "object",
                        "description": "Optional prior simulation result (must include `simulated_ok: true` and `engine_result: \"tesSUCCESS\"`, or the direct output of `xrpl_simulate_tx`)."
                    },
                    "run_simulate": {
                        "type": "boolean",
                        "default": false,
                        "description": "When true, runs live XLS-69 `simulate` via RPC (or local tx-engine if offline) before evaluating the policy."
                    }
                },
                "required": ["tx_json"]
            }
        }),
        json!({
            "name": "xrpl_channel_prepare",
            "description": "1-call unsigned transaction builder for high-frequency agent micro-payment channels (`PaymentChannelCreate`, `PaymentChannelFund`, `PaymentChannelClaim`) with strict parameter validation (classic addresses, drops > 0, settle_delay bounds [60s, 365d]), simulation, and key-free signing handoff.",
            "annotations": {
                "title": "Prepare XRPL Payment Channel Transaction",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["create", "fund", "claim"],
                        "description": "Channel action: `create` (PaymentChannelCreate), `fund` (PaymentChannelFund), or `claim` (PaymentChannelClaim)."
                    },
                    "account": { "type": "string", "description": "Sender classic XRPL r-address." },
                    "destination": { "type": "string", "description": "Recipient classic r-address (required for `create`; must differ from `account`)." },
                    "channel": { "type": "string", "description": "64-char hex Payment Channel ID (required for `fund` and `claim`)." },
                    "amount_drops": { "description": "XRP amount in drops (> 0, string or integer; required for `create` and `fund`, optional for `claim`)." },
                    "balance_drops": { "description": "Cumulative claimed XRP drops (> 0, optional for `claim`; must be <= `amount_drops` if both set)." },
                    "settle_delay": { "type": "integer", "minimum": 60, "maximum": 31536000, "description": "Settlement delay in seconds [60, 31536000] (required for `create`)." },
                    "public_key": { "type": "string", "description": "66-char hex compressed XRPL public key (required for `create`, and for `claim` when `signature` is provided)." },
                    "signature": { "type": "string", "description": "Optional hex claim signature for `claim`." },
                    "cancel_after": { "type": "integer", "minimum": 1, "description": "Optional Ripple epoch CancelAfter timestamp for `create`." },
                    "expiration": { "type": "integer", "minimum": 1, "description": "Optional Ripple epoch Expiration timestamp for `fund`." },
                    "destination_tag": { "type": "integer", "minimum": 0, "description": "Optional DestinationTag for `create`." },
                    "source_tag": { "type": "integer", "minimum": 0, "description": "Optional SourceTag for `create`." },
                    "renew": { "type": "boolean", "default": false, "description": "Set tfRenew flag on `claim`." },
                    "close": { "type": "boolean", "default": false, "description": "Set tfClose flag on `claim`." },
                    "fee_drops": { "description": "Optional explicit Fee in drops (> 0, <= 1,000,000)." }
                },
                "required": ["action", "account"]
            }
        }),
        json!({
            "name": "xrpl_escrow_prepare",
            "description": "1-call unsigned transaction builder for conditional or time-locked agent settlements (`EscrowCreate`, `EscrowFinish`, `EscrowCancel`) with strict invariant validation (classic addresses, drops > 0, cancel_after > finish_after, paired condition/fulfillment), simulation, and key-free signing handoff.",
            "annotations": {
                "title": "Prepare XRPL Escrow Transaction",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["create", "finish", "cancel"],
                        "description": "Escrow action: `create` (EscrowCreate), `finish` (EscrowFinish), or `cancel` (EscrowCancel)."
                    },
                    "account": { "type": "string", "description": "Sender classic XRPL r-address." },
                    "destination": { "type": "string", "description": "Recipient classic r-address (required for `create`)." },
                    "owner": { "type": "string", "description": "Escrow creator classic r-address (required for `finish` and `cancel`)." },
                    "offer_sequence": { "type": "integer", "minimum": 1, "description": "Sequence number of the EscrowCreate tx (required for `finish` and `cancel`)." },
                    "amount_drops": { "description": "XRP amount in drops (> 0, string or integer; required for `create`)." },
                    "finish_after": { "type": "integer", "minimum": 1, "description": "Optional Ripple epoch FinishAfter timestamp for `create`." },
                    "cancel_after": { "type": "integer", "minimum": 1, "description": "Optional Ripple epoch CancelAfter timestamp for `create` (must be > `finish_after` if both set)." },
                    "condition": { "type": "string", "description": "Optional hex-encoded PREIMAGE-SHA-256 DER cryptocondition (<= 128 bytes; required with `fulfillment` on `finish`)." },
                    "fulfillment": { "type": "string", "description": "Optional hex-encoded cryptocondition fulfillment (<= 256 bytes; must be paired with `condition` on `finish`)." },
                    "destination_tag": { "type": "integer", "minimum": 0, "description": "Optional DestinationTag for `create`." },
                    "source_tag": { "type": "integer", "minimum": 0, "description": "Optional SourceTag for `create`." },
                    "fee_drops": { "description": "Optional explicit Fee in drops (> 0, <= 1,000,000)." }
                },
                "required": ["action", "account"]
            }
        }),
    ]
}

fn resource_definitions() -> Vec<Value> {
    vec![
        json!({
            "uri": "xrpl://mainnet/status",
            "name": "XRPL Mainnet Status",
            "description": "Live validated ledger tip, quorum, peers, and node health",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "xrpl://mainnet/fees",
            "name": "XRPL Mainnet Fees",
            "description": "Current base fee, open ledger fee, and reserve requirements",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "xrpl://mainnet/tip",
            "name": "XRPL Validated Tip",
            "description": "Latest validated ledger sequence and hash",
            "mimeType": "application/json"
        }),
    ]
}

fn prompt_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "analyze_account",
            "description": "Inspect an XRPL account's XRP balance, reserves, trustlines, and recent posture.",
            "arguments": [{ "name": "account", "description": "Classic XRPL r-address", "required": true }]
        }),
        json!({
            "name": "simulate_payment",
            "description": "Simulate an XRP payment in-process and prepare a safe human signing payload.",
            "arguments": [
                { "name": "from", "description": "Sender r-address", "required": true },
                { "name": "to", "description": "Destination r-address", "required": true },
                { "name": "amount_xrp", "description": "Amount in XRP", "required": true }
            ]
        }),
        json!({
            "name": "audit_transaction",
            "description": "Fetch and explain an XRPL transaction by hash.",
            "arguments": [{ "name": "tx_hash", "description": "64-char hex tx hash", "required": true }]
        }),
        json!({
            "name": "test_strategy_on_sandbox",
            "description": "Fork live Mainnet state into an ephemeral sandbox and run a multi-step transaction sequence.",
            "arguments": [{ "name": "goal", "description": "What strategy or tx flow to test", "required": true }]
        }),
        json!({
            "name": "setup_relay",
            "description": "Guided runbook for a local AI agent (Claude Code, Cursor, Codex, Antigravity) to set up, launch, and verify a zero-port-forward Challenger Mesh relay on the user's machine.",
            "arguments": [
                { "name": "platform", "description": "Optional platform hint (macos, linux, windows, vps)", "required": false },
                { "name": "mode", "description": "Optional mode (auto, zero_port_docker, native_light, vps_domain)", "required": false },
                { "name": "region", "description": "Optional region label (e.g. us-east, eu-central, community)", "required": false },
                { "name": "label", "description": "Optional relay display label", "required": false }
            ]
        }),
    ]
}

fn handle_prompt_get(params: &Value) -> Result<Value, (i32, String)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| (-32602, "missing prompt `name`".to_owned()))?;
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let text = match name {
        "analyze_account" => {
            let acct = args
                .get("account")
                .and_then(Value::as_str)
                .unwrap_or("<account>");
            format!("Call `xrpl_account_summary` for `{acct}` (with `include_lines: true` and `include_objects: true`) and summarize its liquid XRP, reserves, trustlines, and open positions.")
        }
        "simulate_payment" => {
            let from = args.get("from").and_then(Value::as_str).unwrap_or("<from>");
            let to = args.get("to").and_then(Value::as_str).unwrap_or("<to>");
            let amt = args
                .get("amount_xrp")
                .and_then(Value::as_str)
                .unwrap_or("1");
            format!("Use `xrpl_prepare_tx` to simulate and prepare an unsigned Payment from `{from}` to `{to}` for `{amt}` XRP (convert to drops = amount * 1,000,000). Report the exact TER code, fee, and balance deltas without asking for any seed.")
        }
        "audit_transaction" => {
            let h = args
                .get("tx_hash")
                .and_then(Value::as_str)
                .unwrap_or("<tx_hash>");
            format!("Call `xrpl_explain_tx` for `{h}` and explain what happened, who paid fees, whether it succeeded, and what changed.")
        }
        "test_strategy_on_sandbox" => {
            let goal = args
                .get("goal")
                .and_then(Value::as_str)
                .unwrap_or("test a payment flow");
            format!("Create an ephemeral Mainnet fork with `xrpl_sandbox_create`, execute the transactions for `{goal}` using `xrpl_sandbox_exec`, inspect the before/after diffs with `xrpl_sandbox_inspect`, and clean up with `xrpl_sandbox_drop`.")
        }
        "setup_relay" => {
            let platform = args
                .get("platform")
                .and_then(Value::as_str)
                .unwrap_or("auto-detect");
            let mode = args.get("mode").and_then(Value::as_str).unwrap_or("auto");
            let region = args
                .get("region")
                .and_then(Value::as_str)
                .unwrap_or("community");
            let label = args
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or("Community Relay");
            format!(
                "Help the user set up a Challenger Mesh relay with zero headache (requested platform: `{platform}`, mode: `{mode}`, region: `{region}`, label: `{label}`). Follow these steps:\n\
                 0. First check whether you are a LOCAL agent running on the user's real machine (Claude Code, Cursor, Codex, Antigravity) or a CLOUD chat / temporary sandbox (Claude.ai web/mobile, ChatGPT). If you are in a cloud or temporary container, NEVER try to install or run a relay inside that container: call `xrpl_mesh_join_guide`, immediately give the user the 1-line zero-port copy-paste command from `cloud_chat_fallback` for their OS (macOS/Linux Terminal or Windows PowerShell), and tell them to paste the printed `https://*.trycloudflare.com` URL back so you can verify it live in steps 4–5.\n\
                 1. (Local agents only) Run safe read-only checks on the user's machine to detect OS/arch, whether Docker is running (`docker info`), and whether `cloudflared`, `challenger-light`, or `cargo` are installed.\n\
                 2. Call `xrpl_mesh_join_guide` with the detected platform, region `{region}`, and label `{label}`. Prefer zero-port-forward mode (Docker + outbound Cloudflare Quick Tunnel, or native `challenger-light --join-mesh` with `cloudflared`) so the user never needs a domain, router port forwarding, or to expose their home IP.\n\
                 3. (Local agents only) Present the exact 1-line plan (Docker vs. native, foreground vs. persistent background service) and ask the user to confirm before installing or starting anything, then run it and capture the live `https://*.trycloudflare.com` (or custom domain) URL.\n\
                 4. Call `xrpl_mesh_relay_health` on that live URL to verify `/health` is green.\n\
                 5. Wait ~15 seconds and call `xrpl_mesh_status` to confirm the relay is registered in `network.json`, and summarize how to view logs or cleanly stop/remove it."
            )
        }
        _ => return Err((-32602, format!("unknown prompt `{name}`"))),
    };
    Ok(json!({
        "description": format!("Challenger prompt `{name}`"),
        "messages": [{
            "role": "user",
            "content": { "type": "text", "text": text }
        }]
    }))
}

/// Formats an `xrpl_explain_tx` response from a raw `tx` RPC result, ensuring `delivered_amount`
/// is NEVER synthesized on failed (`tec*`/`tef*`) or unverified partial payments.
#[must_use]
pub fn build_explain_tx_output(hash: &str, res: Value) -> Value {
    let meta = res
        .get("meta")
        .or_else(|| res.get("metaData"))
        .cloned()
        .unwrap_or(Value::Null);
    let fee_drops: u64 = res
        .get("Fee")
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let engine_result = meta.get("TransactionResult").and_then(Value::as_str);
    let succeeded = engine_result == Some("tesSUCCESS");
    let tx_type = res.get("TransactionType").and_then(Value::as_str);
    let flags = res.get("Flags").and_then(Value::as_u64).unwrap_or(0);
    let is_partial_payment = tx_type == Some("Payment") && (flags & 0x0002_0000) != 0;
    let ledger_seq = res.get("ledger_index").and_then(Value::as_u64).unwrap_or(0) as u32;
    let close_time = res.get("date").and_then(Value::as_u64).unwrap_or(0) as u32;
    let amount = res.get("Amount").or_else(|| res.get("DeliverMax"));

    // Match rippled's DeliveredAmount.cpp exactly:
    // 1. Require tesSUCCESS && TransactionType in (Payment, CheckCash, AccountDelete).
    // 2. If meta.DeliveredAmount (or pre-computed delivered_amount) is present, return it.
    // 3. Else if tx.Amount (or DeliverMax) is present and
    //    (ledger_seq >= 4_594_095 || close_time > 446_000_000 || (flags & TF_PARTIAL_PAYMENT) == 0),
    //    return tx.Amount.
    // 4. Else return "unavailable".
    let delivered_amount =
        if succeeded && matches!(tx_type, Some("Payment" | "CheckCash" | "AccountDelete")) {
            if let Some(da) = res
                .get("delivered_amount")
                .or_else(|| meta.get("delivered_amount"))
                .or_else(|| meta.get("DeliveredAmount"))
                .cloned()
            {
                da
            } else if let Some(amt) = amount.filter(|_| {
                ledger_seq >= 4_594_095 || close_time > 446_000_000 || (flags & 0x0002_0000) == 0
            }) {
                amt.clone()
            } else {
                Value::String("unavailable".to_owned())
            }
        } else {
            Value::Null
        };

    json!({
        "hash": res.get("hash").cloned().unwrap_or_else(|| Value::String(hash.to_owned())),
        "transaction_type": res.get("TransactionType"),
        "account": res.get("Account"),
        "destination": res.get("Destination"),
        "amount": amount,
        "delivered_amount": delivered_amount,
        "tx_succeeded": succeeded,
        "is_partial_payment": is_partial_payment,
        "fee_drops": fee_drops,
        "fee_xrp": fee_drops as f64 / 1_000_000.0,
        "engine_result": meta.get("TransactionResult"),
        "ledger_index": res.get("ledger_index"),
        "validated": res.get("validated"),
        "affected_node_count": meta.get("AffectedNodes").and_then(Value::as_array).map_or(0, Vec::len),
        "raw_tx": res,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sandbox_create_validates_xrp_and_argument_types() {
        let srv = McpServer::new(None, "https://challenger.lukejudges.com".into());

        for bad_xrp in [
            json!("500"),
            json!(-10),
            json!(12.5),
            json!(true),
            json!(null),
            json!(0),
            json!({}),
        ] {
            let err = srv
                .call_tool(
                    "xrpl_sandbox_create",
                    &json!({ "fund_accounts": [{ "xrp": bad_xrp }] }),
                )
                .await
                .unwrap_err();
            assert!(
                err.contains("xrp"),
                "expected xrp validation error, got: {err}"
            );
        }

        // Omitting xrp still defaults cleanly to 1000 XRP.
        let ok = srv
            .call_tool("xrpl_sandbox_create", &json!({ "fund_accounts": [{}] }))
            .await
            .unwrap();
        assert_eq!(ok["funded_accounts"][0]["funded_xrp"], 1000);

        // Non-string account or non-array fund_accounts are rejected cleanly.
        assert!(srv
            .call_tool(
                "xrpl_sandbox_create",
                &json!({ "fund_accounts": [{ "account": 123 }] })
            )
            .await
            .is_err());
        assert!(srv
            .call_tool("xrpl_sandbox_create", &json!({ "fund_accounts": "oops" }))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn rejects_nested_and_mixed_case_secrets_before_rpc() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let rpc_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&rpc_hits);
        let server_task = tokio::spawn(async move {
            while let Ok((_stream, _)) = listener.accept().await {
                hits_clone.fetch_add(1, Ordering::SeqCst);
            }
        });

        let rpc = RpcClient::new(&format!("http://{addr}")).unwrap();
        let srv = McpServer::new(
            Some(rpc.clone()),
            "https://challenger.lukejudges.com".into(),
        );
        let tip = LiveTip::default();
        let sb_mgr = SandboxManager::new();
        let sb_id = sb_mgr
            .create(Some(rpc.clone()), tip.clone(), &[], false)
            .unwrap()["sandbox_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let valid_tx = json!({
            "TransactionType": "Payment",
            "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
            "Destination": "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
            "Amount": "1000000"
        });

        let payloads = [
            json!({
                "TransactionType": "Payment",
                "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                "Destination": "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
                "Amount": "1000000",
                "Secret": "sEd123456"
            }),
            json!({
                "TransactionType": "Payment",
                "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                "Destination": "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
                "Amount": "1000000",
                "Memos": [{ "Memo": { "Private_Key": "deadbeef" } }]
            }),
            json!({
                "TransactionType": "Payment",
                "Account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                "Destination": "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
                "Amount": "1000000",
                "Extra": { "nested": [{ "MNEMONIC": "word1 word2" }] }
            }),
        ];

        for tx_json in &payloads {
            let err = srv
                .call_tool(
                    "xrpl_policy_check",
                    &json!({ "tx_json": tx_json, "run_simulate": true }),
                )
                .await
                .unwrap_err();
            assert!(
                err.contains("refusing to accept"),
                "expected secret rejection in xrpl_policy_check, got: {err}"
            );

            for mode in ["rpc", "auto", "local"] {
                let err = srv
                    .call_tool(
                        "xrpl_simulate_tx",
                        &json!({ "tx_json": tx_json, "mode": mode }),
                    )
                    .await
                    .unwrap_err();
                assert!(
                    err.contains("refusing to accept"),
                    "expected secret rejection in xrpl_simulate_tx ({mode}), got: {err}"
                );
            }

            let err = prepare_tx_sync(Some(rpc.clone()), &tip, tx_json, None).unwrap_err();
            assert!(
                err.contains("refusing to accept"),
                "expected secret rejection in prepare_tx_sync, got: {err}"
            );

            let err = srv
                .call_tool("xrpl_prepare_tx", &json!({ "tx_json": tx_json }))
                .await
                .unwrap_err();
            assert!(
                err.contains("refusing to accept"),
                "expected secret rejection in xrpl_prepare_tx, got: {err}"
            );

            let err = simulate_tx_sync(Some(rpc.clone()), &tip, tx_json, None).unwrap_err();
            assert!(
                err.contains("refusing to accept"),
                "expected secret rejection in simulate_tx_sync, got: {err}"
            );

            for exec_args in [
                json!({ "sandbox_id": "sb-nonexistent", "tx_json": tx_json }),
                json!({ "sandbox_id": "sb-nonexistent", "txs": [valid_tx, tx_json] }),
            ] {
                let err = srv
                    .call_tool("xrpl_sandbox_exec", &exec_args)
                    .await
                    .unwrap_err();
                assert!(
                    err.contains("refusing to accept"),
                    "expected secret rejection in xrpl_sandbox_exec, got: {err}"
                );
            }

            let err = sb_mgr
                .exec(&sb_id, &[valid_tx.clone(), tx_json.clone()], true)
                .unwrap_err();
            assert!(
                err.contains("refusing to accept"),
                "expected secret rejection in SandboxManager::exec, got: {err}"
            );
        }

        tokio::task::yield_now().await;
        assert_eq!(
            rpc_hits.load(Ordering::SeqCst),
            0,
            "RPC endpoint must never be contacted when tx_json contains forbidden secrets"
        );
        server_task.abort();
    }
}
