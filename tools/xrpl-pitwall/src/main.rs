//! `xrpl-pitwall` CLI: continuous differential execution oracle, pluggable multi-client
//! conformance verifier, and auto-minimized reproducer harness against `rippled`.

use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use xrpl_pitwall::{
    eval_builtin, load_amendments_file, run_matrix, run_parity, verify_dir_with_client,
    ClientTarget, ParityOptions, PitwallError, PitwallOptions, PitwallReplayer, RippledRpcClient,
    TxReproducer,
};

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let res = match args[0].as_str() {
        "replay" => cmd_replay(&args[1..]).await,
        "follow" => cmd_follow(&args[1..]).await,
        "verify" => cmd_verify(&args[1..]),
        "eval" => cmd_eval(),
        "matrix" => cmd_matrix(&args[1..]),
        "parity" => cmd_parity(&args[1..]).await,
        other => Err(PitwallError::InvalidArg(format!(
            "unknown subcommand `{other}` (expected replay | follow | verify | eval | matrix | parity)"
        ))),
    };

    match res {
        Ok(code) => code,
        Err(e) => {
            eprintln!("xrpl-pitwall error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!(
        "xrpl-pitwall — XRPL differential execution oracle & multi-client conformance harness

USAGE:
  xrpl-pitwall replay --rpc <URL> [--start <SEQ>] [--count <N>] [--network-id <ID>]
                      [--label <NAME>] [--out <DIVERGENCE_DIR>] [--harvest-golden <DIR>]
                      [--amendments-file <PATH>] [--check-post-state]
  xrpl-pitwall follow --rpc <URL> [--poll-ms <MS>] [--network-id <ID>] [--label <NAME>]
                      [--out <DIVERGENCE_DIR>] [--harvest-golden <DIR>]
                      [--amendments-file <PATH>] [--check-post-state]
  xrpl-pitwall verify <FILE_OR_DIR> [--exec <CMD>]
  xrpl-pitwall eval                           (reads fixture-v1 JSON from stdin, writes exec-response-v1 JSON to stdout)
  xrpl-pitwall matrix <FILE_OR_DIR> [--client builtin] [--client name=<CMD>]... [--markdown]
  xrpl-pitwall parity [--target <WSS_URL>] [--ref <WSS_URL>] [--timeout <SECS>] [--filter <SUBSTR>] [--json]"
    );
}

struct CommonFlags {
    rpc_url: String,
    start: Option<u32>,
    count: u32,
    poll_ms: u64,
    opts: PitwallOptions,
}

fn parse_common_flags(args: &[String]) -> Result<CommonFlags, PitwallError> {
    let mut rpc_url = String::new();
    let mut start = None;
    let mut count = 10u32;
    let mut poll_ms = 2500u64;
    let mut opts = PitwallOptions {
        network_label: "xrpl".to_string(),
        ..PitwallOptions::default()
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--rpc" => {
                i += 1;
                rpc_url = args
                    .get(i)
                    .ok_or_else(|| PitwallError::InvalidArg("--rpc requires a URL".into()))?
                    .clone();
            }
            "--start" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| PitwallError::InvalidArg("--start requires a seq".into()))?;
                start = Some(
                    s.parse::<u32>()
                        .map_err(|_| PitwallError::InvalidArg(format!("bad --start: {s}")))?,
                );
            }
            "--count" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| PitwallError::InvalidArg("--count requires a number".into()))?;
                count = s
                    .parse::<u32>()
                    .map_err(|_| PitwallError::InvalidArg(format!("bad --count: {s}")))?;
            }
            "--poll-ms" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| PitwallError::InvalidArg("--poll-ms requires ms".into()))?;
                poll_ms = s
                    .parse::<u64>()
                    .map_err(|_| PitwallError::InvalidArg(format!("bad --poll-ms: {s}")))?;
            }
            "--network-id" => {
                i += 1;
                let s = args.get(i).ok_or_else(|| {
                    PitwallError::InvalidArg("--network-id requires a u32".into())
                })?;
                opts.network_id = Some(
                    s.parse::<u32>()
                        .map_err(|_| PitwallError::InvalidArg(format!("bad --network-id: {s}")))?,
                );
            }
            "--label" => {
                i += 1;
                opts.network_label = args
                    .get(i)
                    .ok_or_else(|| PitwallError::InvalidArg("--label requires a name".into()))?
                    .clone();
            }
            "--out" => {
                i += 1;
                opts.divergence_dir =
                    Some(PathBuf::from(args.get(i).ok_or_else(|| {
                        PitwallError::InvalidArg("--out requires a path".into())
                    })?));
            }
            "--harvest-golden" => {
                i += 1;
                opts.golden_dir = Some(PathBuf::from(args.get(i).ok_or_else(|| {
                    PitwallError::InvalidArg("--harvest-golden requires a path".into())
                })?));
            }
            "--amendments-file" => {
                i += 1;
                let path = args.get(i).ok_or_else(|| {
                    PitwallError::InvalidArg("--amendments-file requires a path".into())
                })?;
                opts.extra_amendments = load_amendments_file(std::path::Path::new(path))?;
            }
            "--check-post-state" => {
                opts.check_post_state = true;
            }
            other => {
                return Err(PitwallError::InvalidArg(format!("unknown flag: {other}")));
            }
        }
        i += 1;
    }

    if rpc_url.is_empty() {
        return Err(PitwallError::InvalidArg("--rpc <URL> is required".into()));
    }

    Ok(CommonFlags {
        rpc_url,
        start,
        count,
        poll_ms,
        opts,
    })
}

async fn cmd_replay(args: &[String]) -> Result<ExitCode, PitwallError> {
    let flags = parse_common_flags(args)?;
    let rpc = RippledRpcClient::new(&flags.rpc_url)?;
    let start_seq = match flags.start {
        Some(s) => s,
        None => rpc
            .validated_seq()
            .await?
            .saturating_sub(flags.count.saturating_sub(1)),
    };

    let mut replayer = PitwallReplayer::new(rpc, flags.opts);
    let mut total_txs = 0usize;
    let mut matched_txs = 0usize;
    let mut diverged_txs = 0usize;

    for seq in start_seq..start_seq.saturating_add(flags.count) {
        let summary = replayer.replay_ledger(seq).await?;
        total_txs += summary.total_txs;
        matched_txs += summary.matched_txs;
        diverged_txs += summary.diverged_txs;

        println!(
            "ledger #{}: {}/{} exact match ({} diverged, {} rpc entry fetches)",
            summary.ledger_seq,
            summary.matched_txs,
            summary.total_txs,
            summary.diverged_txs,
            summary.rpc_entry_fetches
        );
        for rep in &summary.reports {
            if !rep.outcome.matched {
                println!(
                    "  DIVERGED {} ({}): actual={} expected={} meta_match={} post_mismatches={}",
                    rep.outcome.label,
                    rep.tx_type,
                    rep.outcome.actual_ter,
                    rep.outcome.expected_ter,
                    rep.outcome.meta_matched,
                    rep.outcome.post_state_mismatches
                );
                for d in &rep.outcome.diffs {
                    println!("    {d}");
                }
                if let Some(p) = &rep.saved_path {
                    println!("    saved reproducer: {}", p.display());
                }
            }
        }
    }

    let pct = if total_txs == 0 {
        100.0
    } else {
        (matched_txs as f64) * 100.0 / (total_txs as f64)
    };
    println!(
        "\nPITWALL SUMMARY: {matched_txs}/{total_txs} txs matched ({pct:.2}%), {diverged_txs} diverged"
    );

    if diverged_txs == 0 {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(2))
    }
}

async fn cmd_follow(args: &[String]) -> Result<ExitCode, PitwallError> {
    let flags = parse_common_flags(args)?;
    let rpc = RippledRpcClient::new(&flags.rpc_url)?;
    let mut next_seq = match flags.start {
        Some(s) => s,
        None => rpc.validated_seq().await?,
    };
    let mut replayer = PitwallReplayer::new(rpc, flags.opts);
    let mut total_txs = 0usize;
    let mut matched_txs = 0usize;
    let mut diverged_txs = 0usize;

    loop {
        let tip = replayer.rpc().validated_seq().await?;
        while next_seq <= tip {
            let summary = replayer.replay_ledger(next_seq).await?;
            total_txs += summary.total_txs;
            matched_txs += summary.matched_txs;
            diverged_txs += summary.diverged_txs;
            let pct = if total_txs == 0 {
                100.0
            } else {
                (matched_txs as f64) * 100.0 / (total_txs as f64)
            };
            println!(
                "ledger #{}: {}/{} matched (running total: {matched_txs}/{total_txs} = {pct:.2}%, {diverged_txs} diverged)",
                summary.ledger_seq, summary.matched_txs, summary.total_txs
            );
            next_seq += 1;
        }
        tokio::time::sleep(Duration::from_millis(flags.poll_ms)).await;
    }
}

fn cmd_verify(args: &[String]) -> Result<ExitCode, PitwallError> {
    let mut target: Option<PathBuf> = None;
    let mut exec_cmd: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--exec" => {
                i += 1;
                exec_cmd = Some(
                    args.get(i)
                        .ok_or_else(|| {
                            PitwallError::InvalidArg("--exec requires a command".into())
                        })?
                        .clone(),
                );
            }
            arg if !arg.starts_with('-') && target.is_none() => {
                target = Some(PathBuf::from(arg));
            }
            other => {
                return Err(PitwallError::InvalidArg(format!("unknown flag: {other}")));
            }
        }
        i += 1;
    }

    let target = target
        .ok_or_else(|| PitwallError::InvalidArg("verify requires a file or directory".into()))?;
    let client = match exec_cmd {
        Some(cmd) => ClientTarget::External {
            name: "external".to_string(),
            cmd,
        },
        None => ClientTarget::Builtin {
            name: "challenger".to_string(),
        },
    };

    let results = verify_dir_with_client(&target, &client)?;
    let mut passed = 0usize;
    let mut failed = 0usize;
    for (path, outcome) in &results {
        if outcome.matched {
            passed += 1;
            println!("PASS  {} ({})", outcome.label, path.display());
        } else {
            failed += 1;
            println!("FAIL  {} ({})", outcome.label, path.display());
            for d in &outcome.diffs {
                println!("  {d}");
            }
        }
    }
    println!(
        "\nVERIFIED [{}]: {passed}/{} passed, {failed} failed",
        client.name(),
        results.len()
    );
    if failed == 0 {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

fn cmd_eval() -> Result<ExitCode, PitwallError> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let repro: TxReproducer = serde_json::from_str(&input)?;
    let resp = eval_builtin(&repro)?;
    println!("{}", serde_json::to_string(&resp)?);
    Ok(ExitCode::SUCCESS)
}

fn cmd_matrix(args: &[String]) -> Result<ExitCode, PitwallError> {
    let mut target: Option<PathBuf> = None;
    let mut clients: Vec<ClientTarget> = Vec::new();
    let mut markdown = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--client" => {
                i += 1;
                let spec = args.get(i).ok_or_else(|| {
                    PitwallError::InvalidArg("--client requires `builtin` or `name=<cmd>`".into())
                })?;
                clients.push(ClientTarget::parse_spec(spec)?);
            }
            "--markdown" => {
                markdown = true;
            }
            arg if !arg.starts_with('-') && target.is_none() => {
                target = Some(PathBuf::from(arg));
            }
            other => {
                return Err(PitwallError::InvalidArg(format!("unknown flag: {other}")));
            }
        }
        i += 1;
    }

    let target = target
        .ok_or_else(|| PitwallError::InvalidArg("matrix requires a file or directory".into()))?;
    if clients.is_empty() {
        clients.push(ClientTarget::Builtin {
            name: "challenger".to_string(),
        });
    }

    let report = run_matrix(&target, &clients)?;
    let _ = markdown;
    print!("{}", report.render_markdown());

    if report.all_passed() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(2))
    }
}

async fn cmd_parity(args: &[String]) -> Result<ExitCode, PitwallError> {
    let mut opts = ParityOptions::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => {
                i += 1;
                opts.target = args
                    .get(i)
                    .ok_or_else(|| PitwallError::InvalidArg("--target requires a WSS URL".into()))?
                    .clone();
            }
            "--ref" => {
                i += 1;
                opts.reference = args
                    .get(i)
                    .ok_or_else(|| PitwallError::InvalidArg("--ref requires a WSS URL".into()))?
                    .clone();
            }
            "--timeout" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or_else(|| PitwallError::InvalidArg("--timeout requires seconds".into()))?;
                opts.timeout_secs = s
                    .parse::<u64>()
                    .map_err(|_| PitwallError::InvalidArg(format!("bad --timeout: {s}")))?;
            }
            "--filter" => {
                i += 1;
                opts.filter = Some(
                    args.get(i)
                        .ok_or_else(|| {
                            PitwallError::InvalidArg("--filter requires a substring".into())
                        })?
                        .clone(),
                );
            }
            "--json" => {
                opts.json_out = true;
            }
            other => {
                return Err(PitwallError::InvalidArg(format!("unknown flag: {other}")));
            }
        }
        i += 1;
    }

    let summary = run_parity(&opts).await?;
    if summary.fail == 0 {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_common_flags_loads_amendments_file() {
        let id1 = "aa".repeat(32);
        let id2 = "bb".repeat(32);
        use std::io::Write as _;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!(
            "pitwall_amendments_test_{}_{}.txt",
            std::process::id(),
            nanos
        ));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .unwrap();
        writeln!(f, "# test amendments\n\n{id1}\n{id2} # note").unwrap();
        drop(f);

        let args: Vec<String> = vec![
            "--rpc".into(),
            "http://127.0.0.1:5005".into(),
            "--amendments-file".into(),
            tmp.to_string_lossy().into_owned(),
        ];
        let parsed = parse_common_flags(&args).expect("parse_common_flags succeeds");
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(
            parsed.opts.extra_amendments,
            vec![id1.to_ascii_uppercase(), id2.to_ascii_uppercase()]
        );
    }
}
