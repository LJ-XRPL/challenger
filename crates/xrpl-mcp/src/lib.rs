//! AI-native Model Context Protocol (MCP) server and Mainnet-fork sandbox for Challenger.
//!
//! Supports both:
//! - **stdio transport** (`challenger-mcp --stdio`) for Claude Desktop, Claude Code, Cursor, Codex, and Antigravity
//! - **Streamable HTTP transport** (`POST /mcp`, `GET /openapi.json`) for Claude.ai Connectors and ChatGPT Connectors / Custom GPTs.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod http;
pub mod mcp;
pub mod mesh;
pub mod policy;
pub mod rpc_client;
pub mod sandbox;

#[cfg(test)]
mod tests {
    use serde_json::json;
    use xrpl_crypto::AccountId;

    use crate::http::build_openapi_spec;
    use crate::mcp::{McpServer, MCP_PROTOCOL_VERSION};
    use crate::sandbox::{
        prepare_tx_sync, simulate_tx_sync, LiveTip, RpcLazyBacking, SandboxManager,
        MAX_BACKING_CACHE_ENTRIES, MAX_EXEC_TXS, MAX_FUND_ACCOUNTS,
    };
    use xrpl_tx_engine::StateBacking;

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
        assert_eq!(list.len(), 34);
        assert!(list.iter().any(|t| t["name"] == "xrpl_simulate_tx"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_sandbox_exec"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_prepare_tx"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_ledger"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_ledger_entry"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_pay_resolve"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_pay_directory"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_pay_prepare"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_mesh_status"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_mesh_relay_health"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_mesh_join_guide"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_submit_preflight"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_account_history"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_amm_info"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_validator_perf"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_verify_proof"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_path_find"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_account_nfts"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_nft_offers"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_vault_info"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_oracle_get"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_account_query"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_lakehouse_status"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_lakehouse_ledger"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_policy_check"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_channel_prepare"));
        assert!(list.iter().any(|t| t["name"] == "xrpl_escrow_prepare"));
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
        let paths = spec["paths"].as_object().unwrap();
        assert!(paths.contains_key("/tools/xrpl_simulate_tx"));
        assert!(paths.contains_key("/tools/xrpl_sandbox_create"));
        assert!(paths.contains_key("/tools/xrpl_mesh_status"));
        assert!(paths.contains_key("/tools/xrpl_mesh_relay_health"));
        assert!(paths.contains_key("/tools/xrpl_mesh_join_guide"));
        assert!(paths.contains_key("/tools/xrpl_submit_preflight"));
        assert!(paths.contains_key("/tools/xrpl_account_history"));
        assert!(paths.contains_key("/tools/xrpl_amm_info"));
        assert!(paths.contains_key("/tools/xrpl_validator_perf"));
        assert!(paths.contains_key("/tools/xrpl_verify_proof"));
        assert!(paths.contains_key("/tools/xrpl_path_find"));
        assert!(paths.contains_key("/tools/xrpl_account_nfts"));
        assert!(paths.contains_key("/tools/xrpl_nft_offers"));
        assert!(paths.contains_key("/tools/xrpl_vault_info"));
        assert!(paths.contains_key("/tools/xrpl_oracle_get"));
        assert!(paths.contains_key("/tools/xrpl_account_query"));
        assert!(paths.contains_key("/tools/xrpl_lakehouse_status"));
        assert!(paths.contains_key("/tools/xrpl_lakehouse_ledger"));
        assert!(paths.contains_key("/tools/xrpl_policy_check"));
        assert!(paths.contains_key("/tools/xrpl_channel_prepare"));
        assert!(paths.contains_key("/tools/xrpl_escrow_prepare"));
    }

    #[test]
    fn sandbox_rejects_excessive_fund_accounts_and_txs() {
        let mgr = SandboxManager::new();
        let too_many_accounts: Vec<(Option<String>, u64)> =
            (0..=MAX_FUND_ACCOUNTS).map(|_| (None, 10)).collect();
        let err = mgr
            .create(None, LiveTip::default(), &too_many_accounts, false)
            .unwrap_err();
        assert!(err.contains("fund_accounts exceeds maximum"));

        let created = mgr
            .create(
                None,
                LiveTip::default(),
                &[(Some(ALICE.to_owned()), 500)],
                false,
            )
            .unwrap();
        let id = created["sandbox_id"].as_str().unwrap().to_owned();

        let too_many_txs: Vec<serde_json::Value> = (0..=MAX_EXEC_TXS)
            .map(|_| {
                json!({
                    "TransactionType": "Payment",
                    "Account": ALICE,
                    "Destination": BOB,
                    "Amount": "1000"
                })
            })
            .collect();
        let err = mgr.exec(&id, &too_many_txs, false).unwrap_err();
        assert!(err.contains("txs exceeds maximum"));
    }

    #[test]
    fn rpc_lazy_backing_cache_respects_cap() {
        let backing = RpcLazyBacking::new(None, 1, [0u8; 32]);
        for i in 0..(MAX_BACKING_CACHE_ENTRIES + 50) {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&(i as u64).to_be_bytes());
            backing.seed_raw(key, vec![1, 2, 3]);
        }
        let mut first_key = [0u8; 32];
        first_key[..8].copy_from_slice(&0u64.to_be_bytes());
        assert_eq!(backing.get(&first_key).unwrap(), Some(vec![1, 2, 3]));

        let mut overflow_key = [0u8; 32];
        overflow_key[..8].copy_from_slice(&(MAX_BACKING_CACHE_ENTRIES as u64).to_be_bytes());
        assert_eq!(backing.get(&overflow_key).unwrap(), None);
    }

    #[tokio::test]
    async fn mcp_sandbox_create_and_drop_via_call_tool() {
        let srv = McpServer::new(None, "https://challenger.lukejudges.com".into());
        let created = srv
            .call_tool("xrpl_sandbox_create", &json!({}))
            .await
            .unwrap();
        let id = created["sandbox_id"].as_str().unwrap().to_owned();
        let dropped = srv
            .call_tool("xrpl_sandbox_drop", &json!({ "sandbox_id": id }))
            .await
            .unwrap();
        assert_eq!(dropped["dropped"], true);
    }

    #[test]
    fn explain_tx_never_reports_delivered_amount_on_failed_or_unverified_partial_tx() {
        use crate::mcp::build_explain_tx_output;

        // 1. Failed Payment (`tecPATH_PARTIAL`) MUST have tx_succeeded=false and delivered_amount=null
        let tec = build_explain_tx_output(
            "ABC",
            json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": BOB,
                "Amount": "100000000",
                "Fee": "12",
                "meta": { "TransactionResult": "tecPATH_PARTIAL" }
            }),
        );
        assert_eq!(tec["tx_succeeded"], false);
        assert!(tec["delivered_amount"].is_null());

        // 2. Partial Payment (`tfPartialPayment = 0x00020000`) without DeliveredAmount pre-cutoff -> "unavailable" (never Amount!)
        let partial_no_da = build_explain_tx_output(
            "DEF",
            json!({
                "TransactionType": "Payment",
                "Flags": 0x0002_0000u64,
                "Amount": "100000000",
                "Fee": "12",
                "meta": { "TransactionResult": "tesSUCCESS" }
            }),
        );
        assert_eq!(partial_no_da["tx_succeeded"], true);
        assert_eq!(partial_no_da["is_partial_payment"], true);
        assert_eq!(partial_no_da["delivered_amount"], "unavailable");

        // 2b. Partial Payment without DeliveredAmount past ledger_index cutoff -> DeliverMax / Amount
        let partial_post_cutoff = build_explain_tx_output(
            "DEF2",
            json!({
                "TransactionType": "Payment",
                "Flags": 0x0002_0000u64,
                "DeliverMax": "77000000",
                "ledger_index": 4_594_095,
                "Fee": "12",
                "meta": { "TransactionResult": "tesSUCCESS" }
            }),
        );
        assert_eq!(partial_post_cutoff["amount"], "77000000");
        assert_eq!(partial_post_cutoff["delivered_amount"], "77000000");

        // 2c. Non-Payment/CheckCash/AccountDelete tx -> delivered_amount is null
        let acct_set = build_explain_tx_output(
            "DEF3",
            json!({
                "TransactionType": "AccountSet",
                "Fee": "12",
                "meta": { "TransactionResult": "tesSUCCESS" }
            }),
        );
        assert!(acct_set["delivered_amount"].is_null());

        // 3. Partial Payment WITH DeliveredAmount -> exact DeliveredAmount
        let partial_with_da = build_explain_tx_output(
            "GHI",
            json!({
                "TransactionType": "Payment",
                "Flags": 0x0002_0000u64,
                "Amount": "100000000",
                "Fee": "12",
                "meta": {
                    "TransactionResult": "tesSUCCESS",
                    "DeliveredAmount": "5000"
                }
            }),
        );
        assert_eq!(partial_with_da["tx_succeeded"], true);
        assert_eq!(partial_with_da["is_partial_payment"], true);
        assert_eq!(partial_with_da["delivered_amount"], "5000");

        // 4. Full Payment with tesSUCCESS -> falls back to Amount when delivered_amount absent
        let full_ok = build_explain_tx_output(
            "JKL",
            json!({
                "TransactionType": "Payment",
                "Flags": 0,
                "Amount": "25000000",
                "Fee": "12",
                "meta": { "TransactionResult": "tesSUCCESS" }
            }),
        );
        assert_eq!(full_ok["tx_succeeded"], true);
        assert_eq!(full_ok["is_partial_payment"], false);
        assert_eq!(full_ok["delivered_amount"], "25000000");
    }

    #[test]
    fn rpc_lazy_backing_never_caches_rpc_errors_and_implements_succ() {
        use crate::rpc_client::RpcClient;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let call_idx = Arc::new(AtomicUsize::new(0));
        let call_idx_srv = Arc::clone(&call_idx);

        let server_thread = std::thread::spawn(move || {
            for _ in 0..5 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut raw_req = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let n = stream.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw_req.extend_from_slice(&tmp[..n]);
                    if let Some(hdr_end) = raw_req.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr_s = String::from_utf8_lossy(&raw_req[..hdr_end]);
                        let clen: usize = hdr_s
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if raw_req.len() >= hdr_end + 4 + clen {
                            break;
                        }
                    }
                }
                let req_str = String::from_utf8_lossy(&raw_req);
                let step = call_idx_srv.fetch_add(1, Ordering::SeqCst);
                let body = match step {
                    // Call 0: tooBusy error -> MUST error and MUST NOT be cached
                    0 => json!({
                        "result": {
                            "status": "error",
                            "error": "tooBusy",
                            "error_message": "Node overloaded"
                        }
                    }),
                    // Call 1: missing node_binary -> MUST error and MUST NOT be cached
                    1 => json!({
                        "result": { "status": "success" }
                    }),
                    // Call 2: entryNotFound -> legitimately absent, cached as None
                    2 => json!({
                        "result": {
                            "status": "error",
                            "error": "entryNotFound",
                            "error_message": "Entry not found."
                        }
                    }),
                    // Call 3: ledger_data for succ() -> returns two sorted entries
                    3 => {
                        assert!(req_str.contains("ledger_data"));
                        json!({
                            "result": {
                                "status": "success",
                                "state": [
                                    { "index": "0000000000000000000000000000000000000000000000000000000000000010", "data": "AABB" },
                                    { "index": "0000000000000000000000000000000000000000000000000000000000000020", "data": "CCDD" }
                                ]
                            }
                        })
                    }
                    // Call 4: ledger_data failure -> sets sticky_error
                    _ => json!({
                        "result": {
                            "status": "error",
                            "error": "tooBusy",
                            "error_message": "busy"
                        }
                    }),
                };
                let body_bytes = serde_json::to_vec(&body).unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_bytes.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body_bytes);
            }
        });

        let rpc = RpcClient::new(&format!("http://{addr}")).unwrap();
        let backing = RpcLazyBacking::new(Some(rpc), 100, [0u8; 32]);
        let key_a = [0xAAu8; 32];

        // Step 0: tooBusy -> Err, sticky_error set, NOT cached
        assert!(backing.get(&key_a).is_err());
        assert!(backing.sticky_error().is_some());
        assert!(!backing.is_cached(&key_a));
        let _ = backing.take_sticky_error();

        // Step 1: missing node_binary -> Err, sticky_error set, NOT cached
        assert!(backing.get(&key_a).is_err());
        assert!(backing.sticky_error().unwrap().contains("node_binary"));
        assert!(!backing.is_cached(&key_a));
        let _ = backing.take_sticky_error();

        // Step 2: entryNotFound -> Ok(None) AND cached (subsequent get makes 0 network calls)
        assert_eq!(backing.get(&key_a).unwrap(), None);
        assert!(backing.is_cached(&key_a));
        assert_eq!(backing.get(&key_a).unwrap(), None);
        assert_eq!(call_idx.load(Ordering::SeqCst), 3);

        // Step 3: succ() queries ledger_data, returns smallest > start, and caches SLE bytes
        let mut start = [0u8; 32];
        start[31] = 0x05;
        let mut expected = [0u8; 32];
        expected[31] = 0x10;
        let next = backing.succ(&start, None).expect("succ finds 0x10");
        assert_eq!(next, expected);
        assert_eq!(backing.get(&expected).unwrap(), Some(vec![0xAA, 0xBB]));
        assert_eq!(call_idx.load(Ordering::SeqCst), 4);

        // Step 4: succ() RPC failure records sticky_error
        let mut after = [0u8; 32];
        after[31] = 0x30;
        assert_eq!(backing.succ(&after, None), None);
        assert!(backing.sticky_error().is_some());

        let _ = server_thread.join();
    }

    #[test]
    fn prepare_tx_autofills_last_ledger_seq_caps_fee_and_enforces_network_id() {
        let alice = AccountId::from_base58(ALICE).unwrap();
        let mut tip = LiveTip {
            seq: 500,
            open_ledger_fee_drops: 25,
            network_id: Some(21337),
            ..LiveTip::default()
        };

        let ok = prepare_tx_sync(
            None,
            &tip,
            &json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": BOB,
                "Amount": "1000000"
            }),
            Some(&[(alice, 100_000_000)]),
        )
        .unwrap();
        assert_eq!(ok["ready_to_sign"], true);
        assert_eq!(ok["unsigned_tx_json"]["LastLedgerSequence"], 520);
        assert_eq!(ok["unsigned_tx_json"]["Fee"], "25");
        assert_eq!(ok["unsigned_tx_json"]["NetworkID"], 21337);

        // Rejects Fee > 1_000_000 drops unless allow_high_fee: true
        tip.network_id = Some(0);
        let err = prepare_tx_sync(
            None,
            &tip,
            &json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": BOB,
                "Amount": "1000000",
                "Fee": "2000000"
            }),
            Some(&[(alice, 100_000_000)]),
        )
        .unwrap_err();
        assert!(err.contains("safety cap"));

        let allowed = prepare_tx_sync(
            None,
            &tip,
            &json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": BOB,
                "Amount": "1000000",
                "Fee": "2000000",
                "allow_high_fee": true
            }),
            Some(&[(alice, 100_000_000)]),
        )
        .unwrap();
        assert_eq!(allowed["ready_to_sign"], true);
        assert!(allowed["unsigned_tx_json"].get("allow_high_fee").is_none());

        // DeliverMax alias normalizes to Amount; conflicting Amount + DeliverMax is rejected.
        let dm_ok = prepare_tx_sync(
            None,
            &tip,
            &json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": BOB,
                "DeliverMax": "1000000"
            }),
            Some(&[(alice, 100_000_000)]),
        )
        .unwrap();
        assert_eq!(dm_ok["unsigned_tx_json"]["Amount"], "1000000");
        assert!(dm_ok["unsigned_tx_json"].get("DeliverMax").is_none());

        let dm_err = prepare_tx_sync(
            None,
            &tip,
            &json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": BOB,
                "Amount": "1000000",
                "DeliverMax": "2000000"
            }),
            Some(&[(alice, 100_000_000)]),
        )
        .unwrap_err();
        assert!(dm_err.contains("DeliverMax"));
    }

    #[tokio::test]
    async fn http_guards_block_dns_rebinding_and_csrf_while_preserving_proxy_and_monitor() {
        use crate::http::is_allowed_host;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let bind_ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        assert!(is_allowed_host(
            Some("127.0.0.1:5094"),
            bind_ip,
            "https://challenger.lukejudges.com"
        ));
        assert!(is_allowed_host(
            Some("localhost:5094"),
            bind_ip,
            "https://challenger.lukejudges.com"
        ));
        assert!(is_allowed_host(
            Some("[::1]:5094"),
            bind_ip,
            "https://challenger.lukejudges.com"
        ));
        assert!(is_allowed_host(
            Some("challenger.lukejudges.com"),
            bind_ip,
            "https://challenger.lukejudges.com"
        ));
        assert!(!is_allowed_host(
            Some("evil.rebind.com:5094"),
            bind_ip,
            "https://challenger.lukejudges.com"
        ));
        assert!(!is_allowed_host(
            None,
            bind_ip,
            "https://challenger.lukejudges.com"
        ));

        // Probe an unused ephemeral port and run `serve_http` briefly
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let srv = McpServer::new(None, "https://challenger.lukejudges.com".into())
            .with_auth_token(Some("secret-token-123".into()));
        let handle = tokio::spawn(crate::http::serve_http(addr, srv));
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;

        async fn send_raw(addr: std::net::SocketAddr, raw: &str) -> String {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(raw.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            String::from_utf8(out).unwrap()
        }

        // 1. Foreign Host -> 403
        let r_rebind = send_raw(
            addr,
            "GET /openapi.json HTTP/1.1\r\nHost: attacker.evil.com\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_rebind.starts_with("HTTP/1.1 403"), "{r_rebind}");

        // 2. Stack monitor GET /openapi.json with Host: 127.0.0.1:<port> -> 200
        let r_openapi = send_raw(
            addr,
            &format!(
                "GET /openapi.json HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                addr.port()
            ),
        )
        .await;
        assert!(r_openapi.starts_with("HTTP/1.1 200"), "{r_openapi}");

        // 3. POST /mcp with Content-Type: text/plain -> 415 CSRF blocked
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let r_csrf = send_raw(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: challenger.lukejudges.com\r\nContent-Type: text/plain\r\nAuthorization: Bearer secret-token-123\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(r_csrf.starts_with("HTTP/1.1 415"), "{r_csrf}");

        // 4. POST /mcp without Bearer when auth_token is configured -> 401
        let r_unauth = send_raw(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: challenger.lukejudges.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(r_unauth.starts_with("HTTP/1.1 401"), "{r_unauth}");

        // 5. POST /mcp with valid Bearer + application/json -> 200 (and NEVER wildcard ACAO)
        let r_ok = send_raw(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: challenger.lukejudges.com\r\nContent-Type: application/json\r\nAuthorization: Bearer secret-token-123\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(r_ok.starts_with("HTTP/1.1 200"), "{r_ok}");
        assert!(!r_ok.contains("Access-Control-Allow-Origin: *"), "{r_ok}");

        // 6. Cross-origin Origin header -> 403 Forbidden (both OPTIONS and POST)
        let r_xorig = send_raw(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nAuthorization: Bearer secret-token-123\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                addr.port(),
                body.len()
            ),
        )
        .await;
        assert!(r_xorig.starts_with("HTTP/1.1 403"), "{r_xorig}");

        let r_opt_xorig = send_raw(
            addr,
            &format!(
                "OPTIONS /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n",
                addr.port()
            ),
        )
        .await;
        assert!(r_opt_xorig.starts_with("HTTP/1.1 403"), "{r_opt_xorig}");

        // 7. Allowed local Origin on OPTIONS -> 204 echoing exact Origin (no wildcard)
        let r_opt_local = send_raw(
            addr,
            &format!(
                "OPTIONS /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://localhost:3000\r\nConnection: close\r\n\r\n",
                addr.port()
            ),
        )
        .await;
        assert!(r_opt_local.starts_with("HTTP/1.1 204"), "{r_opt_local}");
        assert!(
            r_opt_local.contains("Access-Control-Allow-Origin: http://localhost:3000"),
            "{r_opt_local}"
        );
        assert!(
            !r_opt_local.contains("Access-Control-Allow-Origin: *"),
            "{r_opt_local}"
        );

        // 8. Duplicate Host / Origin / Content-Type headers -> 400 Bad Request
        let r_dup_host = send_raw(
            addr,
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: evil.com\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_dup_host.starts_with("HTTP/1.1 400"), "{r_dup_host}");

        let r_dup_origin = send_raw(
            addr,
            "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_dup_origin.starts_with("HTTP/1.1 400"), "{r_dup_origin}");

        let r_dup_ct = send_raw(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: text/plain\r\nContent-Type: application/json\r\nAuthorization: Bearer secret-token-123\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                addr.port(),
                body.len()
            ),
        )
        .await;
        assert!(r_dup_ct.starts_with("HTTP/1.1 400"), "{r_dup_ct}");

        handle.abort();
    }

    #[tokio::test]
    async fn mesh_join_guide_returns_commands_and_tui_hotkeys() {
        let srv = McpServer::new(None, "https://challenger.lukejudges.com".into());
        let res = srv
            .call_tool(
                "xrpl_mesh_join_guide",
                &json!({
                    "platform": "macos",
                    "domain": "relay.example.com",
                    "region": "us-west"
                }),
            )
            .await
            .unwrap();
        assert_eq!(res["platform"], "macos");
        assert_eq!(res["domain"], "relay.example.com");
        assert_eq!(res["region"], "us-west");
        assert!(res["challenger_light"]["install_command"]
            .as_str()
            .unwrap()
            .contains("xrpl-light-client"));
        assert!(res["challenger_light"]["join_mesh_zero_port"]
            .as_str()
            .unwrap()
            .contains("--join-mesh"));
        assert!(res["challenger_light"]["join_mesh_custom_domain"]
            .as_str()
            .unwrap()
            .contains("--mesh-url https://relay.example.com"));
        assert!(res["zero_port_docker"]["macos_linux_command"]
            .as_str()
            .unwrap()
            .contains("install-relay.sh"));
        assert_eq!(
            res["self_registration_api"]["endpoint"],
            "POST https://challenger.lukejudges.com/api/mesh/register"
        );
        let hotkeys = res["tui_hotkeys"].as_object().unwrap();
        for key in ["g", "r", "m", "t", "s", "u", "n", "l", "p", "?", "q"] {
            assert!(hotkeys.contains_key(key), "missing hotkey `{key}`");
        }
    }

    #[tokio::test]
    async fn mesh_relay_health_blocks_ssrf_targets() {
        let srv = McpServer::new(None, "https://challenger.lukejudges.com".into());
        let blocked = [
            "http://127.0.0.1",
            "http://127.0.0.1:8080/health",
            "https://127.0.0.1/health",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/health",
            "https://192.168.1.1/health",
            "https://172.16.0.1/health",
            "https://localhost/health",
            "https://[::1]/health",
            "https://metadata.google.internal/computeMetadata/v1/",
            "http://light.lukejudges.com/health",
        ];
        for target in blocked {
            let err = srv
                .call_tool("xrpl_mesh_relay_health", &json!({ "relay": target }))
                .await
                .expect_err(&format!("expected SSRF rejection for `{target}`"));
            assert!(
                err.contains("SSRF") || err.contains("https://"),
                "unexpected error for `{target}`: {err}"
            );
        }
    }

    #[tokio::test]
    async fn submit_preflight_validates_signed_tx_and_rejects_bad_sig_and_malformed_hex() {
        use xrpl_codec::field::sf;
        use xrpl_codec::ser::serialize;
        use xrpl_codec::sign::sign_transaction;
        use xrpl_codec::{STAmount, STObject, TransactionType};
        use xrpl_crypto::{KeyType, Seed};

        let srv = McpServer::new(None, "https://challenger.lukejudges.com".into());

        // 1. Malformed hex -> temMALFORMED
        let malformed = srv
            .call_tool("xrpl_submit_preflight", &json!({ "tx_blob": "not-hex!!" }))
            .await
            .unwrap();
        assert_eq!(malformed["valid"], false);
        assert_eq!(malformed["engine_result"], "temMALFORMED");
        assert_eq!(malformed["engine_result_code"], -299);
        assert_eq!(malformed["broadcast"], false);

        // Build a valid Ed25519-signed Payment transaction
        let seed = Seed::from_bytes([0x42u8; 16]);
        let sk = seed.derive_secret_key(KeyType::Ed25519).unwrap();
        let pk = sk.derive_public_key(KeyType::Ed25519).unwrap();
        let sender = pk.account_id();
        let dest = AccountId::from_base58(BOB).unwrap();

        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, sender).unwrap();
        tx.set_account(sf::DESTINATION, dest).unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(10_000_000).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        sign_transaction(&mut tx, &pk, &sk).unwrap();

        let valid_blob = hex::encode_upper(serialize(&tx).unwrap());

        // 2. Valid signed tx (offline, rpc_checked == false) -> valid == true, tesSUCCESS
        let ok = srv
            .call_tool("xrpl_submit_preflight", &json!({ "tx_blob": valid_blob }))
            .await
            .unwrap();
        assert_eq!(ok["valid"], true, "{ok}");
        assert_eq!(ok["engine_result"], "tesSUCCESS");
        assert_eq!(ok["engine_result_code"], 0);
        assert_eq!(ok["tx_type"], "Payment");
        assert_eq!(ok["account"], sender.to_base58());
        assert_eq!(ok["fee_drops"], 12);
        assert_eq!(ok["sequence"], 1);
        assert_eq!(ok["checks"]["signature_valid"], true);
        assert_eq!(ok["checks"]["rpc_checked"], false);
        assert_eq!(ok["tx_hash"].as_str().unwrap().len(), 64);

        // 3. Corrupted signature -> temBAD_SIGNATURE (-282)
        let mut bad_tx = tx.clone();
        let mut sig = bad_tx.get_vl(&sf::TXN_SIGNATURE).unwrap().to_vec();
        sig[0] ^= 0xFF;
        bad_tx.set_vl(sf::TXN_SIGNATURE, sig).unwrap();
        let bad_blob = hex::encode_upper(serialize(&bad_tx).unwrap());

        let bad = srv
            .call_tool("xrpl_submit_preflight", &json!({ "tx_blob": bad_blob }))
            .await
            .unwrap();
        assert_eq!(bad["valid"], false);
        assert_eq!(bad["engine_result"], "temBAD_SIGNATURE");
        assert_eq!(bad["engine_result_code"], -282);
        assert_eq!(bad["checks"]["signature_valid"], false);
    }

    #[tokio::test]
    async fn verify_proof_accepts_valid_shamap_proof_and_rejects_tampered_proof() {
        use xrpl_shamap::{SHAMap, SHAMapKind};

        let srv = McpServer::new(None, "https://challenger.lukejudges.com".into());

        let mut map = SHAMap::new(SHAMapKind::State);
        let key1 = [0x11u8; 32];
        let payload1 = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
        let key2 = [0x22u8; 32];
        let payload2 = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x05, 0x06, 0x07, 0x08];
        map.put(key1, payload1.clone()).unwrap();
        map.put(key2, payload2).unwrap();

        let root = map.root_hash();
        let proof = map.get_proof_path(&key1).expect("proof exists");
        let proof_hex: Vec<String> = proof.iter().map(hex::encode_upper).collect();

        // 1. Valid proof verifies and extracts exact leaf payload
        let ok = srv
            .call_tool(
                "xrpl_verify_proof",
                &json!({
                    "root_hash": hex::encode_upper(root),
                    "key": hex::encode_upper(key1),
                    "proof_nodes": proof_hex,
                }),
            )
            .await
            .unwrap();
        assert_eq!(ok["verified"], true, "{ok}");
        assert_eq!(ok["leaf_hex"], hex::encode_upper(&payload1));
        assert!(ok["error"].is_null());

        // 2. Wrong root hash -> verified: false
        let mut wrong_root = root;
        wrong_root[0] ^= 0xFF;
        let bad_root = srv
            .call_tool(
                "xrpl_verify_proof",
                &json!({
                    "root_hash": hex::encode_upper(wrong_root),
                    "key": hex::encode_upper(key1),
                    "proof_nodes": proof_hex,
                }),
            )
            .await
            .unwrap();
        assert_eq!(bad_root["verified"], false);
        assert!(bad_root["leaf_hex"].is_null());
        assert!(bad_root["error"].is_string());

        // 3. Empty proof_nodes -> verified: false
        let empty = srv
            .call_tool(
                "xrpl_verify_proof",
                &json!({
                    "root_hash": hex::encode_upper(root),
                    "key": hex::encode_upper(key1),
                    "proof_nodes": [],
                }),
            )
            .await
            .unwrap();
        assert_eq!(empty["verified"], false);
        assert!(empty["error"].is_string());
    }

    #[tokio::test]
    async fn mesh_join_guide_and_setup_relay_prompt_provide_zero_port_agent_runbook() {
        let srv = McpServer::new(None, "https://challenger.lukejudges.com".into());

        // 1. macOS zero-port guide includes install-relay.sh, auto-tunnel note, and 5-step agent_runbook
        let mac = srv
            .call_tool(
                "xrpl_mesh_join_guide",
                &json!({ "platform": "macos", "region": "us-east", "label": "Luke Mac" }),
            )
            .await
            .unwrap();
        assert_eq!(mac["platform"], "macos");
        assert!(mac["recommended_command"]
            .as_str()
            .unwrap()
            .contains("install-relay.sh"));
        assert_eq!(mac["mesh_endpoint"], "wss://mesh.lukejudges.com/");
        assert_eq!(mac["mesh_transport"], "websocket-only");
        let runbook = mac["agent_runbook"].as_array().unwrap();
        assert_eq!(runbook.len(), 6);
        assert_eq!(runbook[0]["action"], "check_if_local_or_cloud");
        assert_eq!(runbook[1]["action"], "detect_environment");
        assert_eq!(runbook[4]["action"], "verify_relay_health");
        assert!(
            mac["cloud_chat_fallback"]["copy_paste_one_liners"]["macos_or_linux_docker"]
                .as_str()
                .unwrap()
                .contains("install-relay.sh")
        );

        // 2. Windows guide uses PowerShell install-relay.ps1
        let win = srv
            .call_tool("xrpl_mesh_join_guide", &json!({ "platform": "windows" }))
            .await
            .unwrap();
        assert!(win["recommended_command"]
            .as_str()
            .unwrap()
            .contains("install-relay.ps1"));

        // 3. prompts/list includes setup_relay and prompts/get returns actionable runbook
        let prompts = srv
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "prompts/list",
                "params": {}
            }))
            .await
            .unwrap();
        assert!(prompts["result"]["prompts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "setup_relay"));

        let prompt = srv
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "prompts/get",
                "params": {
                    "name": "setup_relay",
                    "arguments": { "platform": "macos", "region": "eu-central" }
                }
            }))
            .await
            .unwrap();
        let text = prompt["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(text.contains("xrpl_mesh_join_guide"));
        assert!(text.contains("xrpl_mesh_relay_health"));
        assert!(text.contains("xrpl_mesh_status"));
    }

    #[tokio::test]
    async fn lakehouse_ledger_rejects_pre_genesis_and_ssrf_urls() {
        let srv = McpServer::new(None, "https://challenger.lukejudges.com".into());

        let err_seq = srv
            .call_tool("xrpl_lakehouse_ledger", &json!({ "ledger_index": 100 }))
            .await
            .unwrap_err();
        assert!(err_seq.contains("32570"));

        let err_ssrf = srv
            .call_tool(
                "xrpl_lakehouse_ledger",
                &json!({
                    "ledger_index": 32570,
                    "archive_base_url": "https://127.0.0.1/archive/ledger"
                }),
            )
            .await
            .unwrap_err();
        assert!(err_ssrf.contains("SSRF blocked"));

        let err_manifest_ssrf = srv
            .call_tool(
                "xrpl_lakehouse_status",
                &json!({ "manifest_url": "https://169.254.169.254/latest/meta-data" }),
            )
            .await
            .unwrap_err();
        assert!(err_manifest_ssrf.contains("SSRF blocked"));
    }

    #[tokio::test]
    async fn mcp_policy_check_and_machine_payment_rails_tools() {
        let srv = McpServer::new(None, "https://challenger.lukejudges.com".into());

        // 1. xrpl_policy_check: approves valid tx + passing sim_result
        let ok = srv
            .call_tool(
                "xrpl_policy_check",
                &json!({
                    "tx_json": {
                        "TransactionType": "Payment",
                        "Account": ALICE,
                        "Destination": BOB,
                        "Amount": "5000000",
                        "Fee": "12"
                    },
                    "policy": {
                        "max_xrp_per_tx_drops": 10_000_000,
                        "max_fee_drops": 100,
                        "allowed_destinations": [BOB]
                    },
                    "sim_result": {
                        "simulated_ok": true,
                        "engine_result": "tesSUCCESS"
                    }
                }),
            )
            .await
            .unwrap();
        assert_eq!(ok["allowed"], true);
        assert_eq!(ok["effective_xrp_drops"], 5_000_000);
        assert_eq!(ok["fee_drops"], 12);
        assert!(ok["reasons"].as_array().unwrap().is_empty());

        // 2. xrpl_policy_check: fail-closed when run_simulate: true fails offline (unfunded account)
        let denied = srv
            .call_tool(
                "xrpl_policy_check",
                &json!({
                    "tx_json": {
                        "TransactionType": "Payment",
                        "Account": ALICE,
                        "Destination": BOB,
                        "Amount": "5000000",
                        "Fee": "12"
                    },
                    "run_simulate": true
                }),
            )
            .await
            .unwrap();
        assert_eq!(denied["allowed"], false);
        assert!(!denied["reasons"].as_array().unwrap().is_empty());

        // 3. xrpl_channel_prepare builds canonical unsigned PaymentChannelCreate blob & digest
        let chan = srv
            .call_tool(
                "xrpl_channel_prepare",
                &json!({
                    "action": "create",
                    "account": ALICE,
                    "destination": BOB,
                    "amount_drops": "10000000",
                    "settle_delay": 3600,
                    "public_key": "ED04EEC318D6B15C512EF26C8D1271E22F3F552F542C2F67B1B036CD24DC2D1DAE"
                }),
            )
            .await
            .unwrap();
        assert_eq!(
            chan["unsigned_tx_json"]["TransactionType"],
            "PaymentChannelCreate"
        );
        assert_eq!(chan["unsigned_tx_json"]["SettleDelay"], 3600);
        assert_eq!(chan["signing_digest_hex"].as_str().unwrap().len(), 64);
        assert!(!chan["unsigned_tx_blob_hex"].as_str().unwrap().is_empty());

        // 4. xrpl_escrow_prepare builds canonical unsigned EscrowCreate blob & digest
        let esc = srv
            .call_tool(
                "xrpl_escrow_prepare",
                &json!({
                    "action": "create",
                    "account": ALICE,
                    "destination": BOB,
                    "amount_drops": "25000000",
                    "finish_after": 810_000_000u32,
                    "cancel_after": 810_086_400u32
                }),
            )
            .await
            .unwrap();
        assert_eq!(esc["unsigned_tx_json"]["TransactionType"], "EscrowCreate");
        assert_eq!(esc["unsigned_tx_json"]["FinishAfter"], 810_000_000);
        assert_eq!(esc["signing_digest_hex"].as_str().unwrap().len(), 64);
        assert!(!esc["unsigned_tx_blob_hex"].as_str().unwrap().is_empty());

        // 5. xrpl_escrow_prepare rejects invalid parameters cleanly
        let bad_esc = srv
            .call_tool(
                "xrpl_escrow_prepare",
                &json!({
                    "action": "create",
                    "account": ALICE,
                    "destination": BOB,
                    "amount_drops": "0",
                    "finish_after": 810_000_000u32
                }),
            )
            .await
            .unwrap_err();
        assert!(bad_esc.contains("> 0"));
    }
}
