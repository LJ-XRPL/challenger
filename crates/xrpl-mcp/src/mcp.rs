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
        self.auth_token = auth_token.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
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
                "instructions": "Challenger AI-native XRPL Mainnet node (100% key-free: never asks for seeds or broadcasts live transactions). Always cite the validated ledger sequence/hash on reads, convert XRP to drops (1 XRP = 1,000,000 drops) when building transactions, dry-run via xrpl_simulate_tx or an ephemeral Mainnet fork (xrpl_sandbox_*) before calling xrpl_prepare_tx, and present balance diffs + exact TER codes clearly."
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

    async fn resolve_tip(&self) -> LiveTip {
        if let Some(rpc) = &self.rpc {
            if let Ok(tip) = fetch_live_tip(rpc).await {
                return tip;
            }
        }
        LiveTip::default()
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
        if args.get("allow_high_fee").and_then(Value::as_bool) == Some(true) {
            if let Some(m) = tx_json.as_object_mut() {
                m.insert("allow_high_fee".to_owned(), Value::Bool(true));
            }
        }
        let tip = self.resolve_tip().await;
        let rpc = self.rpc.clone();
        self.run_blocking("simulation", move || {
            simulate_tx_sync(rpc, &tip, &tx_json, None)
        })
        .await
    }

    async fn tool_sandbox_create(&self, args: &Value) -> Result<Value, String> {
        let mut fund_accounts = Vec::new();
        if let Some(arr) = args.get("fund_accounts").and_then(Value::as_array) {
            if arr.len() > MAX_FUND_ACCOUNTS {
                return Err(format!(
                    "fund_accounts exceeds maximum of {MAX_FUND_ACCOUNTS} entries per create call"
                ));
            }
            for item in arr {
                let addr = item
                    .get("account")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let xrp = item.get("xrp").and_then(Value::as_u64).unwrap_or(1000);
                fund_accounts.push((addr, xrp));
            }
        }
        let quantum = args
            .get("quantum")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let tip = self.resolve_tip().await;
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
        if args.get("allow_high_fee").and_then(Value::as_bool) == Some(true) {
            if let Some(m) = tx_json.as_object_mut() {
                m.insert("allow_high_fee".to_owned(), Value::Bool(true));
            }
        }
        let tip = self.resolve_tip().await;
        let rpc = self.rpc.clone();
        self.run_blocking("prepare_tx", move || {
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

/// Returns the JSON Schema definitions for all 10 AI-native Challenger MCP tools.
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
            "description": "Dry-run any unsigned XRPL transaction in-process using Challenger's Rust xrpl-tx-engine against live Mainnet state. Returns exact TER result, fee, and before/after balance diffs without spending XRP or requiring private keys.",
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
                    "tx_json": { "type": "object", "description": "XRPL transaction JSON (TransactionType, Account, Destination, Amount, etc.). Fee and Sequence are auto-filled if omitted." }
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
                ledger_seq >= 4_594_095
                    || close_time > 446_000_000
                    || (flags & 0x0002_0000) == 0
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
