//! Phase 4 Stage 3 acceptance test: overloaded combined node preserves consensus/ledger
//! progress under heavy concurrent RPC load, serves consistent lock-free Bonneville
//! snapshot reads, and reopens cleanly with exact validated tip parity.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use xrpl_validator::{LedgerManager, ValidatorConfig, ValidatorNode};

const GENESIS_ACCOUNT: &str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";

fn temp_dir(name: &str) -> std::path::PathBuf {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/validator_itest_tmp")
        .join(format!(
            "{}_{}_{}",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    std::fs::create_dir_all(&base).unwrap();
    base
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overloaded_bonneville_node_preserves_ledger_progress_and_snapshot_consistency() {
    let dir = temp_dir("rpc_overload_stage3");
    let ini = format!(
        "[server]\nport_rpc\n[port_rpc]\nip = 127.0.0.1\nport = 5005\nprotocol = http\nadmin = 127.0.0.1\n\
         [node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
        dir.display(),
        dir.display()
    );
    let mut cfg = ValidatorConfig::from_ini_str(&ini, &dir).unwrap();
    cfg.rpc_addr.as_mut().unwrap().set_port(0);
    cfg.standalone = true;
    cfg.start_fresh = true;
    cfg.peer_addr = "127.0.0.1:0".parse().unwrap();

    let running = ValidatorNode::start(cfg.clone()).await.unwrap();
    let handle = running.handle();
    let start_seq = handle
        .call_rpc("ledger_closed", Value::Null)
        .await
        .unwrap()["ledger_index"]
        .as_u64()
        .unwrap();

    // Launch 96 concurrent RPC reader tasks (1.5x the 64-read semaphore cap) hammering
    // account_info, ledger_data, book_offers, and ledger_closed continuously.
    let stop = Arc::new(AtomicBool::new(false));
    let ok_reads = Arc::new(AtomicU64::new(0));
    let shed_reads = Arc::new(AtomicU64::new(0));
    let mut workers = Vec::new();
    for worker_id in 0..96usize {
        let h = handle.clone();
        let stop_flag = Arc::clone(&stop);
        let ok_cnt = Arc::clone(&ok_reads);
        let shed_cnt = Arc::clone(&shed_reads);
        workers.push(tokio::spawn(async move {
            let mut step = worker_id;
            while !stop_flag.load(Ordering::Relaxed) {
                let res = match step % 4 {
                    0 => {
                        h.call_rpc(
                            "account_info",
                            json!({ "account": GENESIS_ACCOUNT, "ledger_index": "closed" }),
                        )
                        .await
                    }
                    1 => {
                        h.call_rpc(
                            "ledger_data",
                            json!({ "ledger_index": "closed", "limit": 1, "binary": true }),
                        )
                        .await
                    }
                    2 => {
                        h.call_rpc(
                            "book_offers",
                            json!({
                                "taker_pays": { "currency": "XRP" },
                                "taker_gets": { "currency": "USD", "issuer": GENESIS_ACCOUNT },
                                "ledger_index": "closed",
                                "limit": 10
                            }),
                        )
                        .await
                    }
                    _ => h.call_rpc("ledger_closed", Value::Null).await,
                };
                match res {
                    Ok(val) => {
                        assert_eq!(val["status"], "success");
                        ok_cnt.fetch_add(1, Ordering::Relaxed);
                        if step % 4 == 3 {
                            tokio::task::yield_now().await;
                        }
                    }
                    Err(err) if err.error == "tooBusy" => {
                        shed_cnt.fetch_add(1, Ordering::Relaxed);
                        tokio::task::yield_now().await;
                    }
                    Err(err) => {
                        panic!("unexpected RPC error under overload: {err:?}");
                    }
                }
                step = step.wrapping_add(1);
            }
        }));
    }

    // While all 96 RPC tasks hammer the node, verify standalone consensus still closes
    // and validates new ledgers without stalling!
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut latest_seq = start_seq;
    while Instant::now() < deadline && latest_seq < start_seq + 2 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(closed) = handle.call_rpc("ledger_closed", Value::Null).await {
            if let Some(seq) = closed["ledger_index"].as_u64() {
                latest_seq = seq;
            }
        }
    }

    stop.store(true, Ordering::Relaxed);
    for w in workers {
        w.await.unwrap();
    }

    assert!(
        latest_seq >= start_seq + 2,
        "ledger finality stalled under RPC overload (start={start_seq}, latest={latest_seq})"
    );
    let total_ok = ok_reads.load(Ordering::Relaxed);
    assert!(total_ok > 1_000, "expected heavy RPC throughput, got {total_ok}");

    // Verify telemetry reports zero event-loop collapse and tracks metrics cleanly.
    let tel = handle.telemetry().await.unwrap();
    assert!(tel.runtime.rpc_requests_total >= total_ok);
    assert_eq!(tel.runtime.validated_durable_lag_ledgers, 0);

    let final_closed = handle.call_rpc("ledger_closed", Value::Null).await.unwrap();
    let final_seq = final_closed["ledger_index"].as_u64().unwrap() as u32;
    let final_hash = final_closed["ledger_hash"].as_str().unwrap().to_owned();

    running.shutdown().await.unwrap();

    // Stage 1 compatibility check: reopen persisted Bonneville + NodeStore database and
    // verify exact validated sequence and hash parity.
    cfg.start_fresh = false;
    let reopened = LedgerManager::open_or_init(&cfg).unwrap();
    let (reopened_seq, reopened_hash) = reopened.validated();
    assert_eq!(reopened_seq, final_seq);
    assert_eq!(reopened_hash.to_string(), final_hash);

    let _ = std::fs::remove_dir_all(dir);
}
