//! AI-native Model Context Protocol (MCP) server and Mainnet-fork sandbox for Challenger.
//!
//! Supports both:
//! - **stdio transport** (`challenger-mcp --stdio`) for Claude Desktop, Claude Code, Cursor, Codex, and Antigravity
//! - **Streamable HTTP transport** (`POST /mcp`, `GET /openapi.json`) for Claude.ai Connectors and ChatGPT Connectors / Custom GPTs.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod http;
pub mod mcp;
pub mod rpc_client;
pub mod sandbox;

#[cfg(test)]
mod tests {
    use serde_json::json;
    use xrpl_crypto::AccountId;

    use crate::http::build_openapi_spec;
    use crate::mcp::{McpServer, MCP_PROTOCOL_VERSION};
    use crate::sandbox::{prepare_tx_sync, simulate_tx_sync, LiveTip, SandboxManager};

    const ALICE: &str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
    const BOB: &str = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";

    #[tokio::test]
    async fn mcp_initialize_and_tools_list() {
        let srv = McpServer::new(None, "https://challenger.lukejudges.com".into());
        let init = srv
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {}
            }))
            .await
            .expect("initialize returns response");
        assert_eq!(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

        let tools = srv
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            }))
            .await
            .expect("tools/list returns response");
        let list = tools["result"]["tools"].as_array().unwrap();
        assert_eq!(list.len(), 10);
        assert!(list.iter().any(|t| t["name"] == "xrpl_simulate_tx"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_sandbox_exec"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_prepare_tx"));
    }

    #[test]
    fn simulate_payment_in_process_returns_exact_balance_diffs() {
        let alice = AccountId::from_base58(ALICE).unwrap();
        let tip = LiveTip::default();
        let tx = json!({
            "TransactionType": "Payment",
            "Account": ALICE,
            "Destination": BOB,
            "Amount": "50000000"
        });
        let res = simulate_tx_sync(None, &tip, &tx, Some(&[(alice, 1_000_000_000)])).unwrap();
        assert_eq!(res["engine_result"], "tesSUCCESS");
        assert_eq!(res["success"], true);
        let diffs = res["state_diffs"].as_array().unwrap();
        assert!(diffs
            .iter()
            .any(|d| d["account"] == BOB && d["after_drops"] == 50_000_000));
    }

    #[test]
    fn sandbox_create_exec_inspect_drop_lifecycle() {
        let mgr = SandboxManager::new();
        let created = mgr
            .create(
                None,
                LiveTip::default(),
                &[(Some(ALICE.to_owned()), 500), (None, 100)],
                false,
            )
            .unwrap();
        let id = created["sandbox_id"].as_str().unwrap().to_owned();
        let funded = created["funded_accounts"].as_array().unwrap();
        let generated_bob = funded[1]["account"].as_str().unwrap().to_owned();

        let exec = mgr
            .exec(
                &id,
                &[json!({
                    "TransactionType": "Payment",
                    "Account": ALICE,
                    "Destination": generated_bob,
                    "Amount": "25000000"
                })],
                true,
            )
            .unwrap();
        assert_eq!(exec["results"][0]["engine_result"], "tesSUCCESS");

        let inspected = mgr.inspect(&id, &generated_bob).unwrap();
        assert_eq!(inspected["sandbox_state"]["balance_drops"], 125_000_000);

        let dropped = mgr.drop_sandbox(&id).unwrap();
        assert_eq!(dropped["dropped"], true);
    }

    #[test]
    fn prepare_tx_rejects_secrets_and_builds_handoff() {
        let alice = AccountId::from_base58(ALICE).unwrap();
        let tip = LiveTip::default();

        // Must refuse secret/seed fields
        let err = prepare_tx_sync(
            None,
            &tip,
            &json!({ "TransactionType": "Payment", "Account": ALICE, "seed": "sEd123" }),
            Some(&[(alice, 1_000_000_000)]),
        )
        .unwrap_err();
        assert!(err.contains("never handles private keys"));

        // Clean unsigned tx produces valid blob + STX signing digest
        let ok = prepare_tx_sync(
            None,
            &tip,
            &json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": BOB,
                "Amount": "20000000"
            }),
            Some(&[(alice, 1_000_000_000)]),
        )
        .unwrap();
        assert_eq!(ok["ready_to_sign"], true);
        assert_eq!(ok["signing_digest_hex"].as_str().unwrap().len(), 64);
        assert!(!ok["unsigned_tx_blob_hex"].as_str().unwrap().is_empty());
    }

    #[test]
    fn openapi_spec_lists_all_tools() {
        let spec = build_openapi_spec("https://challenger.lukejudges.com");
        assert_eq!(spec["openapi"], "3.1.0");
        assert!(spec["paths"]
            .as_object()
            .unwrap()
            .contains_key("/tools/xrpl_simulate_tx"));
        assert!(spec["paths"]
            .as_object()
            .unwrap()
            .contains_key("/tools/xrpl_sandbox_create"));
    }
}
