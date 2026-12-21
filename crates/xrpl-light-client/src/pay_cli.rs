//! Challenger Pay CLI subcommands (`challenger-light pay <init|register|resolve|directory|send>`).
//!
//! Shares the exact same Rust `xrpl_light_core::pay` pure-XRP payment lock, Ed25519 handle claim
//! verification, TOFU handle pinning, and OutcomeUnknown-safe finality logic as the Light PWA.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use xrpl_light_core::pay::{
    build_and_sign_xrp_payment, normalize_handle, sign_handle_claim, verify_handle_claim,
    wallet_from_random_bytes, wallet_from_seed, MAX_PAY_FEE_DROPS,
};

const FEE_SETTINGS_KEYLET: &str =
    "4BC50C9B0D8515D3EAAE1E74B29A95804346C491EE1A95BF25E4AAB854A6A651";

#[derive(Debug, Serialize, Deserialize)]
struct LocalPayWallet {
    seed_hex: String,
    pub_key_hex: String,
    address: String,
}

#[derive(Debug, Clone, Deserialize)]
struct DirectoryAccount {
    handle: String,
    address: String,
    pub_key_hex: String,
    timestamp: u64,
    sig_hex: String,
}

fn data_dir() -> Result<PathBuf, String> {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| "cannot determine home directory".to_owned())?;
    let dir = PathBuf::from(home).join(".challenger-light");
    fs::create_dir_all(&dir).map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
    Ok(dir)
}

fn wallet_path() -> Result<PathBuf, String> {
    Ok(data_dir()?.join("pay_wallet.json"))
}

fn tofu_pins_path() -> Result<PathBuf, String> {
    Ok(data_dir()?.join("pay_tofu_pins.json"))
}

fn write_private_file(path: &PathBuf, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("failed to open {} with 0600 mode: {e}", path.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to chmod 0600 {}: {e}", path.display()))?;
    }
    Ok(())
}

fn load_wallet() -> Result<LocalPayWallet, String> {
    let p = wallet_path()?;
    let raw = fs::read_to_string(&p).map_err(|_| {
        format!(
            "no wallet at {} — run `challenger-light pay init` first",
            p.display()
        )
    })?;
    serde_json::from_str(&raw).map_err(|e| format!("corrupt wallet file: {e}"))
}

fn check_and_pin_tofu(handle: &str, address: &str) -> Result<(), String> {
    let p = tofu_pins_path()?;
    let mut pins: BTreeMap<String, String> = fs::read_to_string(&p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    if let Some(prev) = pins.get(handle) {
        if prev != address {
            return Err(format!(
                "SECURITY ALERT: @{handle} previously resolved to {prev} but directory now returned {address} — blocked"
            ));
        }
        return Ok(());
    }
    pins.insert(handle.to_owned(), address.to_owned());
    let encoded = serde_json::to_vec_pretty(&pins).map_err(|e| e.to_string())?;
    write_private_file(&p, &encoded)
}

fn parse_xrp_to_drops(input: &str) -> Result<u64, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("amount is required".to_owned());
    }
    let mut parts = s.split('.');
    let whole_str = parts.next().unwrap_or("");
    let frac_str = parts.next().unwrap_or("");
    if parts.next().is_some()
        || whole_str.is_empty()
        || !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
        || frac_str.len() > 6
    {
        return Err("invalid XRP amount (up to 6 decimal places)".to_owned());
    }
    let whole: u64 = whole_str
        .parse()
        .map_err(|_| "XRP amount overflow".to_owned())?;
    let mut padded = frac_str.to_owned();
    while padded.len() < 6 {
        padded.push('0');
    }
    let frac: u64 = padded.parse().unwrap_or(0);
    let drops = whole
        .checked_mul(1_000_000)
        .and_then(|v| v.checked_add(frac))
        .ok_or_else(|| "XRP amount overflow".to_owned())?;
    if drops == 0 {
        return Err("amount must be > 0 XRP".to_owned());
    }
    Ok(drops)
}

fn format_drops(drops: u64) -> String {
    let whole = drops / 1_000_000;
    let frac = format!("{:06}", drops % 1_000_000);
    let trimmed = frac.trim_end_matches('0');
    if trimmed.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{trimmed}")
    }
}

fn parse_loopback_host_port(url: &str) -> Result<String, String> {
    let stripped = url
        .trim()
        .strip_prefix("http://")
        .ok_or_else(|| "URL must be a local http:// loopback URL".to_owned())?;
    let host_port = stripped.split('/').next().unwrap_or(stripped).trim();
    if let Ok(sock) = host_port.parse::<std::net::SocketAddr>() {
        if !sock.ip().is_loopback() {
            return Err(format!("refusing non-loopback address {host_port}"));
        }
        return Ok(host_port.to_owned());
    }
    if let Some((host, port)) = host_port.rsplit_once(':') {
        if host.eq_ignore_ascii_case("localhost")
            && !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
        {
            return Ok(format!("127.0.0.1:{port}"));
        }
    }
    Err(format!("refusing non-loopback host '{host_port}'"))
}

async fn local_rpc_call(rpc_url: &str, method: &str, param: Value) -> Result<Value, String> {
    let host_port = parse_loopback_host_port(rpc_url)?;
    let body = serde_json::to_string(&json!({ "method": method, "params": [param] }))
        .map_err(|e| e.to_string())?;
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let raw = tokio::time::timeout(Duration::from_secs(10), async {
        let mut stream = TcpStream::connect(&host_port)
            .await
            .map_err(|e| format!("failed to connect to local light RPC {host_port}: {e}"))?;
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("RPC write failed: {e}"))?;
        let mut buf = Vec::new();
        stream
            .take(512 * 1024)
            .read_to_end(&mut buf)
            .await
            .map_err(|e| format!("RPC read failed: {e}"))?;
        Ok::<Vec<u8>, String>(buf)
    })
    .await
    .map_err(|_| format!("local light RPC {host_port} timed out after 10s"))??;
    let text = String::from_utf8_lossy(&raw);
    let (head, body_str) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from local light RPC".to_owned())?;
    let status_line = head.lines().next().unwrap_or("");
    if !(status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200")) {
        return Err(format!(
            "local light RPC returned non-200 status: {status_line}"
        ));
    }
    serde_json::from_str(body_str).map_err(|e| format!("invalid JSON from local light RPC: {e}"))
}

async fn resolve_verified_recipient(raw_handle: &str) -> Result<DirectoryAccount, String> {
    let clean = normalize_handle(raw_handle)?;
    let path = format!("/api/light/pay/resolve?handle={clean}");
    let resp = crate::tui::https_json_request("GET", &path, None).await?;
    if resp.get("found").and_then(Value::as_bool) != Some(true) {
        return Err(format!("@{clean} is not registered on Challenger Pay"));
    }
    let acct: DirectoryAccount = serde_json::from_value(
        resp.get("account")
            .cloned()
            .ok_or_else(|| "missing account in directory response".to_owned())?,
    )
    .map_err(|e| format!("malformed directory account: {e}"))?;
    let returned = normalize_handle(&acct.handle)?;
    if returned != clean {
        return Err(format!(
            "SECURITY ALERT: directory returned @{returned} instead of @{clean}"
        ));
    }
    let ok = verify_handle_claim(
        &acct.pub_key_hex,
        &acct.address,
        &acct.handle,
        acct.timestamp,
        &acct.sig_hex,
    )?;
    if !ok {
        return Err(format!(
            "SECURITY ALERT: invalid Ed25519 claim signature for @{clean}"
        ));
    }
    check_and_pin_tofu(&returned, &acct.address)?;
    Ok(acct)
}

fn print_pay_help() {
    eprintln!(
        "Challenger Pay CLI (Experimental — Closed Pure-XRP P2P Network)\n\
         \n\
         Usage:\n\
           challenger-light pay init [--import <64-hex-seed>]\n\
           challenger-light pay register <@handle>\n\
           challenger-light pay resolve <@handle>\n\
           challenger-light pay directory [prefix]\n\
           challenger-light pay send <@handle> <amount_xrp> [--memo <text>] [--rpc http://127.0.0.1:5005]\n"
    );
}

pub async fn run_pay_cli(args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        print_pay_help();
        return Ok(());
    };
    match sub {
        "-h" | "--help" | "help" => {
            print_pay_help();
            Ok(())
        }
        "init" => {
            let mut import_seed: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--import" && i + 1 < args.len() {
                    import_seed = Some(args[i + 1].clone());
                    i += 2;
                } else {
                    return Err(format!("unknown flag: {}", args[i]));
                }
            }
            let wallet = if let Some(seed_hex) = import_seed {
                let id = wallet_from_seed(&seed_hex)?;
                LocalPayWallet {
                    seed_hex,
                    pub_key_hex: id.pub_key_hex,
                    address: id.address,
                }
            } else {
                let mut seed = [0u8; 32];
                openssl::rand::rand_bytes(&mut seed).map_err(|e| format!("CSPRNG failed: {e}"))?;
                let gen = wallet_from_random_bytes(seed)?;
                LocalPayWallet {
                    seed_hex: gen.seed_hex,
                    pub_key_hex: gen.pub_key_hex,
                    address: gen.address,
                }
            };
            let p = wallet_path()?;
            let encoded = serde_json::to_vec_pretty(&wallet).map_err(|e| e.to_string())?;
            write_private_file(&p, &encoded)?;
            println!(
                "{}",
                json!({
                    "ok": true,
                    "address": wallet.address,
                    "pub_key_hex": wallet.pub_key_hex,
                    "wallet_file": p.display().to_string(),
                })
            );
            Ok(())
        }
        "register" => {
            let handle = args
                .get(1)
                .ok_or_else(|| "usage: challenger-light pay register <@handle>".to_owned())?;
            let wallet = load_wallet()?;
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let claim = sign_handle_claim(&wallet.seed_hex, handle, ts)?;
            let body = serde_json::to_string(&claim).map_err(|e| e.to_string())?;
            let resp =
                crate::tui::https_json_request("POST", "/api/light/pay/register", Some(&body))
                    .await?;
            if resp.get("ok").and_then(Value::as_bool) != Some(true) {
                return Err(format!("registration failed: {resp}"));
            }
            println!("{resp}");
            Ok(())
        }
        "resolve" => {
            let handle = args
                .get(1)
                .ok_or_else(|| "usage: challenger-light pay resolve <@handle>".to_owned())?;
            let acct = resolve_verified_recipient(handle).await?;
            println!(
                "{}",
                json!({
                    "ok": true,
                    "verified_ed25519": true,
                    "tofu_pinned": true,
                    "handle": acct.handle,
                    "address": acct.address,
                    "pub_key_hex": acct.pub_key_hex,
                    "timestamp": acct.timestamp,
                })
            );
            Ok(())
        }
        "directory" => {
            let q: String = args
                .get(1)
                .map(|s| {
                    s.trim()
                        .trim_start_matches('@')
                        .to_ascii_lowercase()
                        .chars()
                        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
                        .take(24)
                        .collect()
                })
                .unwrap_or_default();
            let path = format!("/api/light/pay/directory?q={q}&limit=25");
            let resp = crate::tui::https_json_request("GET", &path, None).await?;
            let mut verified = Vec::new();
            if let Some(arr) = resp.get("accounts").and_then(Value::as_array) {
                for item in arr {
                    if let Ok(a) = serde_json::from_value::<DirectoryAccount>(item.clone()) {
                        if verify_handle_claim(
                            &a.pub_key_hex,
                            &a.address,
                            &a.handle,
                            a.timestamp,
                            &a.sig_hex,
                        )
                        .unwrap_or(false)
                        {
                            verified.push(json!({
                                "handle": a.handle,
                                "address": a.address,
                                "verified_ed25519": true,
                            }));
                        }
                    }
                }
            }
            println!(
                "{}",
                json!({ "ok": true, "count": verified.len(), "accounts": verified })
            );
            Ok(())
        }
        "send" => {
            let handle = args.get(1).ok_or_else(|| {
                "usage: challenger-light pay send <@handle> <amount_xrp>".to_owned()
            })?;
            let amount_str = args.get(2).ok_or_else(|| {
                "usage: challenger-light pay send <@handle> <amount_xrp>".to_owned()
            })?;
            let mut memo: Option<String> = None;
            let mut rpc_url = "http://127.0.0.1:5005".to_owned();
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--memo" if i + 1 < args.len() => {
                        memo = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--rpc" if i + 1 < args.len() => {
                        rpc_url = args[i + 1].clone();
                        i += 2;
                    }
                    other => return Err(format!("unknown flag: {other}")),
                }
            }
            let wallet = load_wallet()?;
            let amount_drops = parse_xrp_to_drops(amount_str)?;

            // 1-3. Run recipient resolve + sender account_info + FeeSettings + validated tip in parallel!
            let (rec_res, sender_res, fee_res, tip_res) = tokio::join!(
                resolve_verified_recipient(handle),
                local_rpc_call(
                    &rpc_url,
                    "account_info",
                    json!({ "account": wallet.address })
                ),
                local_rpc_call(
                    &rpc_url,
                    "ledger_entry",
                    json!({ "index": FEE_SETTINGS_KEYLET })
                ),
                local_rpc_call(&rpc_url, "ledger", json!({ "ledger_index": "validated" })),
            );
            let recipient = rec_res?;
            if recipient.address == wallet.address {
                return Err("self-payments are not allowed".to_owned());
            }
            let sender_info = sender_res?;
            if sender_info
                .pointer("/result/challenger_proof/verified_locally")
                .and_then(Value::as_bool)
                != Some(true)
            {
                return Err(
                    "sender account_info was not cryptographically verified by challenger-light"
                        .to_owned(),
                );
            }
            let acct_data = sender_info
                .pointer("/result/account_data")
                .ok_or_else(|| format!("sender account not funded or unverified: {sender_info}"))?;
            let balance_drops: u64 = acct_data
                .get("Balance")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let seq: u32 = acct_data
                .get("Sequence")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| "missing sender Sequence".to_owned())?;
            let owner_count: u64 = acct_data
                .get("OwnerCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let reserve_drops = 1_000_000u64.saturating_add(owner_count.saturating_mul(200_000));

            let fee_drops: u64 = match fee_res {
                Ok(v) => {
                    let base = v
                        .pointer("/result/node/BaseFeeDrops")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(15);
                    base.saturating_mul(12)
                        .div_ceil(10)
                        .clamp(10, MAX_PAY_FEE_DROPS)
                }
                Err(_) => 15,
            };

            if balance_drops
                < amount_drops
                    .saturating_add(fee_drops)
                    .saturating_add(reserve_drops)
            {
                return Err(format!(
                    "insufficient spendable XRP (balance {} XRP, reserve {} XRP)",
                    format_drops(balance_drops),
                    format_drops(reserve_drops)
                ));
            }

            let tip = tip_res?;
            let current_seq = tip
                .pointer("/result/ledger_index")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| "waiting for quorum-validated ledger header".to_owned())?;
            let last_ledger_seq = current_seq.saturating_add(20);

            // 4. Hard-locked pure-XRP Payment signing
            let signed = build_and_sign_xrp_payment(
                &wallet.seed_hex,
                &recipient.address,
                &amount_drops.to_string(),
                seq,
                &fee_drops.to_string(),
                last_ledger_seq,
                memo.as_deref(),
            )?;

            // 5. Broadcast via local light RPC
            let sub_res =
                local_rpc_call(&rpc_url, "submit", json!({ "tx_blob": signed.tx_blob })).await?;
            if sub_res
                .pointer("/result/broadcast")
                .and_then(Value::as_bool)
                != Some(true)
            {
                return Err(format!("broadcast failed: {sub_res}"));
            }

            // 6. OutcomeUnknown-safe verified SHAMap finality polling (with 120s wall-clock deadline)
            let poll_deadline = tokio::time::Instant::now() + Duration::from_secs(120);
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if let Ok(tx_res) =
                    local_rpc_call(&rpc_url, "tx", json!({ "transaction": signed.tx_hash })).await
                {
                    if tx_res.pointer("/result/validated").and_then(Value::as_bool) == Some(true)
                        && tx_res
                            .pointer("/result/challenger_proof/verified_locally")
                            .and_then(Value::as_bool)
                            == Some(true)
                    {
                        let tx_result_str = tx_res
                            .pointer("/result/meta/TransactionResult")
                            .and_then(Value::as_str);
                        let succeeded = tx_result_str == Some("tesSUCCESS");
                        println!(
                            "{}",
                            json!({
                                "ok": succeeded,
                                "to_handle": recipient.handle,
                                "destination": recipient.address,
                                "amount_xrp": format_drops(amount_drops),
                                "tx_hash": signed.tx_hash,
                                "ledger_index": tx_res.pointer("/result/ledger_index"),
                                "tx_result": tx_res.pointer("/result/meta/TransactionResult"),
                            })
                        );
                        if succeeded {
                            return Ok(());
                        }
                        return Err(format!(
                            "payment validated with non-success result: {}",
                            tx_result_str.unwrap_or("unknown")
                        ));
                    }
                }
                let tip_now =
                    local_rpc_call(&rpc_url, "ledger", json!({ "ledger_index": "validated" }))
                        .await
                        .ok()
                        .and_then(|v| v.pointer("/result/ledger_index").and_then(Value::as_u64))
                        .unwrap_or(0) as u32;
                if tip_now > last_ledger_seq || tokio::time::Instant::now() >= poll_deadline {
                    let post_info = local_rpc_call(
                        &rpc_url,
                        "account_info",
                        json!({ "account": wallet.address }),
                    )
                    .await
                    .ok();
                    let verified_acct = post_info
                        .as_ref()
                        .and_then(|v| v.pointer("/result/challenger_proof/verified_locally"))
                        .and_then(Value::as_bool)
                        == Some(true);
                    let post_lgr = post_info
                        .as_ref()
                        .and_then(|v| v.pointer("/result/ledger_index"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as u32;
                    let post_seq = post_info
                        .as_ref()
                        .and_then(|v| v.pointer("/result/account_data/Sequence"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as u32;
                    if verified_acct
                        && post_lgr > last_ledger_seq
                        && post_seq > 0
                        && post_seq <= seq
                    {
                        return Err(format!(
                            "payment expired before ledger #{last_ledger_seq} (verified Sequence {post_seq} unchanged — safe to retry)"
                        ));
                    }
                    return Err(format!(
                        "OutcomeUnknown: ledger passed #{last_ledger_seq} without a confirmed tx proof (tx {}); verify balance before retrying",
                        signed.tx_hash
                    ));
                }
            }
        }
        other => Err(format!(
            "unknown pay subcommand '{other}' (run `challenger-light pay --help`)"
        )),
    }
}
