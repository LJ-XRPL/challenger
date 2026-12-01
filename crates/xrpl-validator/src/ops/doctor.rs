//! `challenger doctor` — Pre-flight and live validator host diagnostics.

use std::process::{Command, ExitCode};

use serde::Serialize;
use serde_json::json;

use crate::error::ValidatorError;
use crate::ops::json_rpc_call;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

pub fn help_text() -> &'static str {
    "challenger doctor — Pre-flight & live XRPL validator host diagnostics\n\n\
USAGE:\n  \
  challenger doctor [--rpc <URL>] [--peer <HOST:PORT>] [--json]\n"
}

pub async fn run(args: &[String]) -> Result<ExitCode, ValidatorError> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", help_text());
        return Ok(ExitCode::SUCCESS);
    }
    let json_out = args.iter().any(|a| a == "--json");
    let rpc_url = args
        .windows(2)
        .find(|w| w[0] == "--rpc")
        .map(|w| w[1].as_str());
    let peer_target = args
        .windows(2)
        .find(|w| w[0] == "--peer")
        .map(|w| w[1].as_str())
        .unwrap_or("r.ripple.com:51235");

    let mut checks = Vec::new();
    checks.push(check_cpu_cores());
    checks.push(check_memory());
    checks.push(check_open_files());
    checks.push(check_clock_sync());
    checks.push(check_tcp_bbr());
    checks.push(check_disk_space());
    checks.push(check_peer_reachability(peer_target).await);

    if let Some(url) = rpc_url {
        checks.extend(check_live_rpc(url).await);
    }

    let has_fail = checks.iter().any(|c| c.status == CheckStatus::Fail);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": !has_fail,
                "checks": checks,
            }))?
        );
    } else {
        println!("Challenger Doctor — Validator Host Diagnostics\n");
        for c in &checks {
            let tag = match c.status {
                CheckStatus::Pass => "[PASS]",
                CheckStatus::Warn => "[WARN]",
                CheckStatus::Fail => "[FAIL]",
            };
            println!("  {tag} {:22} {}", c.name, c.detail);
        }
        println!(
            "\nVerdict: {}",
            if has_fail {
                "ISSUES DETECTED — fix [FAIL] items before validating"
            } else {
                "HEALTHY"
            }
        );
    }

    Ok(if has_fail {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

fn check_cpu_cores() -> DoctorCheck {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let status = if cores >= 8 {
        CheckStatus::Pass
    } else if cores >= 4 {
        CheckStatus::Warn
    } else {
        CheckStatus::Fail
    };
    DoctorCheck {
        name: "CPU Cores".to_owned(),
        status,
        detail: format!("{cores} vCPU(s) detected (recommended: >= 8 dedicated vCPU for Mainnet)"),
    }
}

fn check_memory() -> DoctorCheck {
    if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
        let total_kb: u64 = meminfo
            .lines()
            .find(|l| l.starts_with("MemTotal:"))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let gb = (total_kb as f64) / (1024.0 * 1024.0);
        let status = if gb >= 15.0 {
            CheckStatus::Pass
        } else if gb >= 7.5 {
            CheckStatus::Warn
        } else {
            CheckStatus::Fail
        };
        return DoctorCheck {
            name: "System Memory".to_owned(),
            status,
            detail: format!("{gb:.1} GiB RAM (recommended: >= 16 GiB)"),
        };
    }
    DoctorCheck {
        name: "System Memory".to_owned(),
        status: CheckStatus::Warn,
        detail: "unable to read /proc/meminfo on this OS".to_owned(),
    }
}

fn check_open_files() -> DoctorCheck {
    if let Ok(limits) = std::fs::read_to_string("/proc/self/limits") {
        if let Some(line) = limits.lines().find(|l| l.starts_with("Max open files")) {
            let soft: u64 = line
                .split_whitespace()
                .nth(3)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let status = if soft >= 65_536 {
                CheckStatus::Pass
            } else if soft >= 4_096 {
                CheckStatus::Warn
            } else {
                CheckStatus::Fail
            };
            return DoctorCheck {
                name: "File Descriptors".to_owned(),
                status,
                detail: format!("soft limit = {soft} (recommended: >= 65536)"),
            };
        }
    }
    DoctorCheck {
        name: "File Descriptors".to_owned(),
        status: CheckStatus::Warn,
        detail: "unable to inspect ulimit -n".to_owned(),
    }
}

fn check_clock_sync() -> DoctorCheck {
    if let Ok(out) = Command::new("timedatectl")
        .args(["show", "-p", "NTPSynchronized", "--value"])
        .output()
    {
        if out.status.success() {
            let val = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if val == "yes" {
                return DoctorCheck {
                    name: "NTP Clock Sync".to_owned(),
                    status: CheckStatus::Pass,
                    detail: "system clock is NTP-synchronized (critical for XRPL consensus)"
                        .to_owned(),
                };
            }
            return DoctorCheck {
                name: "NTP Clock Sync".to_owned(),
                status: CheckStatus::Fail,
                detail: "NTP is NOT synchronized — clock drift > 500ms breaks validator agreement"
                    .to_owned(),
            };
        }
    }
    DoctorCheck {
        name: "NTP Clock Sync".to_owned(),
        status: CheckStatus::Warn,
        detail: "timedatectl unavailable; verify chrony/ntpd manually".to_owned(),
    }
}

fn check_tcp_bbr() -> DoctorCheck {
    if let Ok(cc) = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control") {
        let cc = cc.trim();
        let status = if cc == "bbr" {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        };
        return DoctorCheck {
            name: "TCP Congestion".to_owned(),
            status,
            detail: format!("active={cc} (recommended: bbr for low-latency P2P)"),
        };
    }
    DoctorCheck {
        name: "TCP Congestion".to_owned(),
        status: CheckStatus::Warn,
        detail: "unable to read tcp_congestion_control".to_owned(),
    }
}

fn check_disk_space() -> DoctorCheck {
    if let Ok(out) = Command::new("df").args(["-BG", "."]).output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(line) = text.lines().nth(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 5 {
                    let avail_gb: u64 = cols[3].trim_end_matches('G').parse().unwrap_or(0);
                    let pct: u64 = cols[4].trim_end_matches('%').parse().unwrap_or(0);
                    let status = if avail_gb >= 50 && pct < 85 {
                        CheckStatus::Pass
                    } else if avail_gb >= 15 && pct < 92 {
                        CheckStatus::Warn
                    } else {
                        CheckStatus::Fail
                    };
                    return DoctorCheck {
                        name: "Disk Free Space".to_owned(),
                        status,
                        detail: format!("{avail_gb} GiB free ({pct}% used)"),
                    };
                }
            }
        }
    }
    DoctorCheck {
        name: "Disk Free Space".to_owned(),
        status: CheckStatus::Warn,
        detail: "unable to query df".to_owned(),
    }
}

async fn check_peer_reachability(target: &str) -> DoctorCheck {
    match tokio::time::timeout(
        std::time::Duration::from_secs(4),
        tokio::net::TcpStream::connect(target),
    )
    .await
    {
        Ok(Ok(_)) => DoctorCheck {
            name: "XRPL Hub P2P".to_owned(),
            status: CheckStatus::Pass,
            detail: format!("TCP reachable: {target}"),
        },
        Ok(Err(e)) => DoctorCheck {
            name: "XRPL Hub P2P".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("cannot connect to {target}: {e}"),
        },
        Err(_) => DoctorCheck {
            name: "XRPL Hub P2P".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("timed out connecting to {target}"),
        },
    }
}

async fn check_live_rpc(url: &str) -> Vec<DoctorCheck> {
    let mut out = Vec::new();
    match json_rpc_call(url, "server_info", json!({})).await {
        Ok(res) => {
            let info = &res["info"];
            let state = info["server_state"].as_str().unwrap_or("unknown");
            let peers = info["peers"].as_u64().unwrap_or(0);
            let seq = info["validated_ledger"]["seq"].as_u64().unwrap_or(0);
            let age = info["validated_ledger"]["age"].as_u64().unwrap_or(999);
            let status = if matches!(state, "full" | "proposing" | "validating") && age <= 15 {
                CheckStatus::Pass
            } else if age <= 60 {
                CheckStatus::Warn
            } else {
                CheckStatus::Fail
            };
            out.push(DoctorCheck {
                name: "Live Node RPC".to_owned(),
                status,
                detail: format!("state={state} peers={peers} validated=#{seq} age={age}s"),
            });
        }
        Err(e) => {
            out.push(DoctorCheck {
                name: "Live Node RPC".to_owned(),
                status: CheckStatus::Fail,
                detail: format!("RPC {url} unreachable: {e}"),
            });
        }
    }
    out
}
