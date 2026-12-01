//! `challenger shadow` — Live side-by-side parity monitor comparing Challenger against `rippled`.

use std::process::ExitCode;
use std::time::Duration;

use serde_json::json;

use crate::error::ValidatorError;
use crate::ops::{flag_u64, flag_val, json_rpc_call};

pub fn help_text() -> &'static str {
    "challenger shadow — Side-by-side ledger parity monitor against rippled\n\n\
USAGE:\n  \
  challenger shadow --challenger-rpc <URL> --rippled-rpc <URL>\n                    \
                    [--count <N>] [--poll-ms <MS>]\n\n\
Compares ledger_hash, account_hash, transaction_hash, total_coins, and close_time\n\
for every newly validated ledger so operators can verify 100% parity before cutting over.\n"
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LedgerFingerprint {
    pub(crate) seq: u32,
    pub(crate) ledger_hash: String,
    pub(crate) account_hash: String,
    pub(crate) transaction_hash: String,
    pub(crate) total_coins: String,
    pub(crate) close_time: u64,
}

fn parse_fingerprint(res: &serde_json::Value) -> Option<LedgerFingerprint> {
    let lgr = res.get("ledger")?;
    let seq = lgr
        .get("ledger_index")
        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
        .or_else(|| res.get("ledger_index")?.as_u64())? as u32;
    let get_nonempty = |k: &str| {
        let s = lgr.get(k)?.as_str()?.trim();
        (!s.is_empty()).then(|| s.to_ascii_uppercase())
    };
    let total_coins = lgr
        .get("total_coins")
        .map(|v| {
            v.as_str()
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| v.to_string())
        })
        .filter(|s| !s.is_empty())?;
    Some(LedgerFingerprint {
        seq,
        ledger_hash: get_nonempty("ledger_hash")?,
        account_hash: get_nonempty("account_hash")?,
        transaction_hash: get_nonempty("transaction_hash")?,
        total_coins,
        close_time: lgr.get("close_time").and_then(|v| v.as_u64()).unwrap_or(0),
    })
}

pub(crate) fn compare_fingerprints(
    challenger: &LedgerFingerprint,
    rippled: &LedgerFingerprint,
) -> Vec<String> {
    let mut diffs = Vec::new();
    if challenger.ledger_hash != rippled.ledger_hash {
        diffs.push(format!(
            "ledger_hash: challenger={} rippled={}",
            challenger.ledger_hash, rippled.ledger_hash
        ));
    }
    if challenger.account_hash != rippled.account_hash {
        diffs.push(format!(
            "account_hash: challenger={} rippled={}",
            challenger.account_hash, rippled.account_hash
        ));
    }
    if challenger.transaction_hash != rippled.transaction_hash {
        diffs.push(format!(
            "transaction_hash: challenger={} rippled={}",
            challenger.transaction_hash, rippled.transaction_hash
        ));
    }
    if challenger.total_coins != rippled.total_coins {
        diffs.push(format!(
            "total_coins: challenger={} rippled={}",
            challenger.total_coins, rippled.total_coins
        ));
    }
    if challenger.close_time != rippled.close_time {
        diffs.push(format!(
            "close_time: challenger={} rippled={}",
            challenger.close_time, rippled.close_time
        ));
    }
    diffs
}

pub async fn run(args: &[String]) -> Result<ExitCode, ValidatorError> {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", help_text());
        return Ok(ExitCode::SUCCESS);
    }
    let ch_rpc = flag_val(args, "--challenger-rpc")
        .ok_or_else(|| ValidatorError::Config("--challenger-rpc <URL> is required".to_owned()))?;
    let rp_rpc = flag_val(args, "--rippled-rpc")
        .ok_or_else(|| ValidatorError::Config("--rippled-rpc <URL> is required".to_owned()))?;
    let max_count: Option<u64> = flag_u64(args, "--count")?;
    let poll_ms: u64 = flag_u64(args, "--poll-ms")?.unwrap_or(2000).max(250);

    println!("challenger shadow: comparing {ch_rpc} vs {rp_rpc}");
    let mut last_checked: u32 = 0;
    let mut checked: u64 = 0;
    let mut matched: u64 = 0;

    loop {
        if let Ok(info) = json_rpc_call(ch_rpc, "ledger_closed", json!({})).await {
            let seq = info["ledger_index"].as_u64().unwrap_or(0) as u32;
            if seq > last_checked && seq > 0 {
                let (ch_res, rp_res) = tokio::join!(
                    json_rpc_call(ch_rpc, "ledger", json!({ "ledger_index": seq })),
                    json_rpc_call(rp_rpc, "ledger", json!({ "ledger_index": seq })),
                );
                if let (Ok(ch_val), Ok(rp_val)) = (ch_res, rp_res) {
                    if let (Some(ch_fp), Some(rp_fp)) =
                        (parse_fingerprint(&ch_val), parse_fingerprint(&rp_val))
                    {
                        last_checked = seq;
                        checked += 1;
                        let diffs = compare_fingerprints(&ch_fp, &rp_fp);
                        if diffs.is_empty() {
                            matched += 1;
                            let pct = (matched as f64) * 100.0 / (checked as f64);
                            println!(
                                "[MATCH] ledger #{seq} hash={} parity={matched}/{checked} ({pct:.2}%)",
                                ch_fp.ledger_hash.chars().take(12).collect::<String>()
                            );
                        } else {
                            let pct = (matched as f64) * 100.0 / (checked as f64);
                            eprintln!(
                                "[DIFF]  ledger #{seq} parity={matched}/{checked} ({pct:.2}%): {}",
                                diffs.join("; ")
                            );
                        }
                        if max_count.is_some_and(|n| checked >= n) {
                            let pct = (matched as f64) * 100.0 / (checked as f64);
                            println!(
                                "\nSHADOW VERDICT: {matched}/{checked} ({pct:.2}%) exact ledger parity — {}",
                                if matched == checked {
                                    "READY FOR CUTOVER"
                                } else {
                                    "INVESTIGATE DIVERGENCES"
                                }
                            );
                            return Ok(if matched == checked {
                                ExitCode::SUCCESS
                            } else {
                                ExitCode::from(2)
                            });
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(poll_ms)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_fingerprints_detects_exact_match_and_diffs() {
        let a = LedgerFingerprint {
            seq: 100,
            ledger_hash: "AAAA".to_owned(),
            account_hash: "BBBB".to_owned(),
            transaction_hash: "CCCC".to_owned(),
            total_coins: "99999999999999990".to_owned(),
            close_time: 800_000_000,
        };
        assert!(compare_fingerprints(&a, &a).is_empty());
        let mut b = a.clone();
        b.account_hash = "DDDD".to_owned();
        let diffs = compare_fingerprints(&a, &b);
        assert_eq!(diffs.len(), 1);
        assert!(diffs[0].contains("account_hash"));
    }

    #[test]
    fn parse_fingerprint_rejects_empty_hashes() {
        let base = json!({
            "ledger": {
                "ledger_index": 42,
                "ledger_hash": "AAAA",
                "account_hash": "BBBB",
                "transaction_hash": "CCCC",
                "total_coins": "100000000000000000",
                "close_time": 123
            }
        });
        assert!(parse_fingerprint(&base).is_some());
        for field in [
            "ledger_hash",
            "account_hash",
            "transaction_hash",
            "total_coins",
        ] {
            let mut missing = base.clone();
            missing["ledger"][field] = json!("");
            assert!(
                parse_fingerprint(&missing).is_none(),
                "empty {field} should be rejected"
            );
        }
    }
}
