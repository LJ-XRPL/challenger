//! `challenger amendments` — Amendment status table, flag-ledger countdown, and veto/unveto CLI.

use std::process::ExitCode;

use serde_json::json;

use crate::error::ValidatorError;
use crate::ops::json_rpc_call;

pub fn help_text() -> &'static str {
    "challenger amendments — Inspect and vote on XRPL amendments\n\n\
USAGE:\n  \
  challenger amendments --rpc <URL> [--filter enabled|voting|vetoed|all]\n  \
  challenger amendments --rpc <URL> veto <AMENDMENT_NAME_OR_ID>\n  \
  challenger amendments --rpc <URL> unveto <AMENDMENT_NAME_OR_ID>\n"
}

fn flag_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

pub async fn run(args: &[String]) -> Result<ExitCode, ValidatorError> {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", help_text());
        return Ok(ExitCode::SUCCESS);
    }
    let rpc_url = flag_val(args, "--rpc")
        .ok_or_else(|| ValidatorError::Config("--rpc <URL> is required".to_owned()))?;

    // Check for `veto <NAME>` or `unveto <NAME>` action.
    for w in args.windows(2) {
        if w[0] == "veto" || w[0] == "unveto" {
            let veto_flag = w[0] == "veto";
            let feature = &w[1];
            let res = json_rpc_call(
                rpc_url,
                "feature",
                json!({ "feature": feature, "vetoed": veto_flag }),
            )
            .await?;
            if let Some(err) = res.get("error").and_then(|v| v.as_str()) {
                return Err(ValidatorError::Startup(format!(
                    "feature RPC failed: {err} ({})",
                    res.get("error_message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                )));
            }
            println!(
                "Updated amendment `{feature}` -> vetoed={veto_flag}\n{}",
                serde_json::to_string_pretty(&res)?
            );
            return Ok(ExitCode::SUCCESS);
        }
    }

    let filter = flag_val(args, "--filter").unwrap_or("all");
    let (info_res, feat_res) = tokio::join!(
        json_rpc_call(rpc_url, "server_info", json!({})),
        json_rpc_call(rpc_url, "feature", json!({})),
    );
    let seq = info_res
        .ok()
        .and_then(|v| v["info"]["validated_ledger"]["seq"].as_u64())
        .unwrap_or(0);
    let next_flag = if seq == 0 {
        256
    } else {
        ((seq / 256) + 1) * 256
    };
    let until_flag = next_flag.saturating_sub(seq);

    let features = feat_res?;
    let map = features
        .get("features")
        .and_then(|v| v.as_object())
        .ok_or_else(|| ValidatorError::Startup("unexpected `feature` RPC response".to_owned()))?;

    let mut rows: Vec<(String, String, bool, bool, bool)> = map
        .iter()
        .map(|(id, v)| {
            let name = v
                .get("name")
                .and_then(|x| x.as_str())
                .unwrap_or("(unnamed)")
                .to_owned();
            let enabled = v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false);
            let supported = v
                .get("supported")
                .and_then(|x| x.as_bool())
                .unwrap_or(false);
            let vetoed = v.get("vetoed").and_then(|x| x.as_bool()).unwrap_or(false);
            (name, id.clone(), enabled, supported, vetoed)
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));

    let enabled_cnt = rows.iter().filter(|r| r.2).count();
    let vetoed_cnt = rows.iter().filter(|r| r.4).count();
    let voting_cnt = rows.iter().filter(|r| !r.2 && r.3 && !r.4).count();

    println!(
        "Challenger Amendments — Ledger #{seq} (next flag ledger #{next_flag} in {until_flag} ledgers)"
    );
    println!(
        "Summary: {} total | {} enabled | {} voting YES | {} vetoed\n",
        rows.len(),
        enabled_cnt,
        voting_cnt,
        vetoed_cnt
    );
    println!(
        "{:<34} {:<10} {:<10} {:<14}",
        "NAME", "STATUS", "SUPPORTED", "ID"
    );
    println!("{}", "-".repeat(72));
    for (name, id, enabled, supported, vetoed) in rows {
        let status = if enabled {
            "ENABLED"
        } else if vetoed {
            "VETOED"
        } else if supported {
            "VOTING"
        } else {
            "UNSUPP"
        };
        let keep = match filter {
            "enabled" => enabled,
            "voting" => !enabled && supported && !vetoed,
            "vetoed" => vetoed,
            _ => true,
        };
        if keep {
            println!(
                "{:<34} {:<10} {:<10} {}…",
                name,
                status,
                if supported { "yes" } else { "no" },
                &id[..12.min(id.len())]
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}
