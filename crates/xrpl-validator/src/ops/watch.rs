//! `challenger watch` — Proactive validator alerting watchdog (webhook / stdout).

use std::collections::HashSet;
use std::process::ExitCode;
use std::time::Duration;

use serde_json::json;

use crate::error::ValidatorError;
use crate::ops::{flag_u64, flag_val, http_request, json_rpc_call};

pub fn help_text() -> &'static str {
    "challenger watch — Proactive XRPL validator alerting watchdog\n\n\
USAGE:\n  \
  challenger watch --rpc <URL> [--webhook <URL>] [--interval <SECS>]\n                   \
                   [--min-peers <N>] [--max-age <SECS>] [--once]\n\n\
ALERTS ON:\n  \
  - RPC unreachable / node down\n  \
  - Validated ledger stall (age > --max-age, default 20s)\n  \
  - Low peer count (peers < --min-peers, default 3)\n  \
  - Server state degradation (not full / proposing / validating)\n  \
  - Automatic recovery notices when an alert clears\n"
}

pub async fn run(args: &[String]) -> Result<ExitCode, ValidatorError> {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", help_text());
        return Ok(ExitCode::SUCCESS);
    }
    let rpc_url = flag_val(args, "--rpc")
        .ok_or_else(|| ValidatorError::Config("--rpc <URL> is required".to_owned()))?;
    let webhook = flag_val(args, "--webhook");
    let interval_s: u64 = flag_u64(args, "--interval")?.unwrap_or(10).max(2);
    let min_peers: u64 = flag_u64(args, "--min-peers")?.unwrap_or(3);
    let max_age: u64 = flag_u64(args, "--max-age")?.unwrap_or(20);
    let once = args.iter().any(|a| a == "--once");

    let mut active_alerts: HashSet<String> = HashSet::new();
    println!(
        "challenger watch: monitoring {rpc_url} every {interval_s}s (min_peers={min_peers}, max_age={max_age}s{})",
        webhook.map_or_else(String::new, |w| format!(", webhook={w}"))
    );

    loop {
        let mut current: Vec<(String, String)> = Vec::new();
        let mut rpc_ok = false;
        match json_rpc_call(rpc_url, "server_info", json!({})).await {
            Ok(res) => {
                rpc_ok = true;
                let info = &res["info"];
                let state = info["server_state"].as_str().unwrap_or("unknown");
                let peers = info["peers"].as_u64().unwrap_or(0);
                let seq = info["validated_ledger"]["seq"].as_u64().unwrap_or(0);
                let age = info["validated_ledger"]["age"].as_u64().unwrap_or(999);

                if !matches!(state, "full" | "proposing" | "validating") {
                    current.push((
                        "server_state".to_owned(),
                        format!("Validator state degraded: `{state}` (validated #{seq})"),
                    ));
                }
                if peers < min_peers {
                    current.push((
                        "low_peers".to_owned(),
                        format!("Low peer count: {peers} < {min_peers}"),
                    ));
                }
                if age > max_age {
                    current.push((
                        "ledger_stall".to_owned(),
                        format!("Validated ledger stalled: #{seq} age={age}s (> {max_age}s)"),
                    ));
                }
                if current.is_empty() {
                    println!("[OK] state={state} peers={peers} validated=#{seq} age={age}s");
                }
            }
            Err(e) => {
                current.push((
                    "rpc_unreachable".to_owned(),
                    format!("Validator RPC unreachable ({rpc_url}): {e}"),
                ));
            }
        }

        let current_keys: HashSet<String> = current.iter().map(|(k, _)| k.clone()).collect();
        for (key, msg) in &current {
            if active_alerts.insert(key.clone()) {
                emit_alert(webhook, "FIRING", key, msg).await;
            }
        }
        if rpc_ok {
            let resolved: Vec<String> = active_alerts.difference(&current_keys).cloned().collect();
            for key in resolved {
                active_alerts.remove(&key);
                emit_alert(
                    webhook,
                    "RESOLVED",
                    &key,
                    &format!("Alert `{key}` cleared."),
                )
                .await;
            }
        }

        if once {
            return Ok(if active_alerts.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            });
        }
        tokio::time::sleep(Duration::from_secs(interval_s)).await;
    }
}

async fn emit_alert(webhook: Option<&str>, severity: &str, key: &str, message: &str) {
    let line = format!("[{severity}] ({key}) {message}");
    eprintln!("{line}");
    if let Some(url) = webhook {
        // Compatible with Slack (`text`), Discord (`content`), and generic webhook JSON consumers.
        let payload = json!({
            "text": line,
            "content": line,
            "severity": severity,
            "alert": key,
            "message": message,
        });
        if let Ok(bytes) = serde_json::to_vec(&payload) {
            match http_request(
                "POST",
                url,
                Some(&bytes),
                &[("Content-Type", "application/json")],
                Duration::from_secs(5),
            )
            .await
            {
                Ok((status, _)) if (200..300).contains(&status) => {}
                Ok((status, _)) => {
                    eprintln!("[WARN] webhook delivery to {url} returned HTTP {status}");
                }
                Err(e) => {
                    eprintln!("[WARN] webhook delivery to {url} failed: {e}");
                }
            }
        }
    }
}
