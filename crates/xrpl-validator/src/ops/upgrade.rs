//! `challenger upgrade` — Release check and ledger-boundary-aware restart helper.

use std::process::{Command, ExitCode};
use std::time::Duration;

use serde_json::{json, Value};

use crate::error::ValidatorError;
use crate::ops::{flag_val, http_request, json_rpc_call};

pub fn help_text() -> &'static str {
    "challenger upgrade — Release version check & ledger-boundary restart helper\n\n\
USAGE:\n  \
  challenger upgrade --check [--repo <OWNER/REPO>]\n  \
  challenger upgrade --rpc <URL> --wait-boundary [--restart-cmd <CMD>]\n\n\
Waits for a clean newly-validated ledger close boundary before running `--restart-cmd`\n\
(e.g. `systemctl restart challenger` or `docker compose up -d --build`) and verifies\n\
the node rejoins consensus.\n"
}

fn valid_github_repo(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    let ok = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    ok(owner) && ok(name)
}

pub async fn run(args: &[String]) -> Result<ExitCode, ValidatorError> {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", help_text());
        return Ok(ExitCode::SUCCESS);
    }

    let current_ver = env!("CARGO_PKG_VERSION");
    if args.iter().any(|a| a == "--check") {
        let repo = flag_val(args, "--repo").unwrap_or("LJ-XRPL/challenger");
        if !valid_github_repo(repo) {
            return Err(ValidatorError::Config(format!(
                "invalid --repo `{repo}` (expected OWNER/REPO)"
            )));
        }
        let url = format!("https://api.github.com/repos/{repo}/releases/latest");
        let (status, body) = http_request(
            "GET",
            &url,
            None,
            &[("Accept", "application/vnd.github+json")],
            Duration::from_secs(10),
        )
        .await?;
        if status == 404 {
            println!("Local version: challenger-{current_ver} (no GitHub releases published yet at {repo})");
            return Ok(ExitCode::SUCCESS);
        }
        if status >= 400 {
            return Err(ValidatorError::Startup(format!(
                "GitHub Releases API returned HTTP {status}"
            )));
        }
        let val: Value = serde_json::from_slice(&body)?;
        let tag = val["tag_name"].as_str().unwrap_or("unknown");
        let html_url = val["html_url"].as_str().unwrap_or("");
        println!("Local version:  challenger-{current_ver}");
        println!("Latest release: {tag} ({html_url})");
        return Ok(ExitCode::SUCCESS);
    }

    if args.iter().any(|a| a == "--wait-boundary") {
        let rpc_url = flag_val(args, "--rpc").ok_or_else(|| {
            ValidatorError::Config("--rpc <URL> is required with --wait-boundary".to_owned())
        })?;
        let start_seq = json_rpc_call(rpc_url, "ledger_closed", json!({})).await?["ledger_index"]
            .as_u64()
            .unwrap_or(0);
        if start_seq == 0 {
            return Err(ValidatorError::Startup(
                "node has no closed ledger yet (ledger_index == 0)".to_owned(),
            ));
        }
        println!("Waiting for clean ledger boundary after #{start_seq}…");
        let mut boundary_seq = start_seq;
        let mut reached = false;
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if let Ok(res) = json_rpc_call(rpc_url, "ledger_closed", json!({})).await {
                let seq = res["ledger_index"].as_u64().unwrap_or(0);
                if seq > start_seq {
                    boundary_seq = seq;
                    reached = true;
                    break;
                }
            }
        }
        if !reached {
            return Err(ValidatorError::Startup(format!(
                "timed out waiting for ledger close boundary after #{start_seq}"
            )));
        }
        println!("Clean ledger close boundary reached at #{boundary_seq}.");

        if let Some(restart_cmd) = flag_val(args, "--restart-cmd") {
            println!("Executing restart command: {restart_cmd}");
            let status = Command::new("sh").arg("-c").arg(restart_cmd).status()?;
            if !status.success() {
                return Err(ValidatorError::Startup(format!(
                    "restart command exited with {status}"
                )));
            }
            println!("Waiting for node RPC to come back online…");
            for _ in 0..60 {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if let Ok(info) = json_rpc_call(rpc_url, "server_info", json!({})).await {
                    let state = info["info"]["server_state"].as_str().unwrap_or("unknown");
                    let seq = info["info"]["validated_ledger"]["seq"]
                        .as_u64()
                        .unwrap_or(0);
                    if seq >= boundary_seq && matches!(state, "full" | "proposing" | "validating") {
                        println!(
                            "Upgrade complete: node rejoined at state={state} validated=#{seq} ✓"
                        );
                        return Ok(ExitCode::SUCCESS);
                    }
                }
            }
            return Err(ValidatorError::Startup(
                "node did not rejoin within 60s after restart".to_owned(),
            ));
        }
        return Ok(ExitCode::SUCCESS);
    }

    print!("{}", help_text());
    Ok(ExitCode::SUCCESS)
}
