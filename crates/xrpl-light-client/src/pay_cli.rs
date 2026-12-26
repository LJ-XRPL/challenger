//! Challenger Pay CLI subcommands (`challenger-light pay <init|register|resolve|directory|send>`).
//!
//! Shares the exact same Rust `xrpl_light_core::pay` pure-XRP payment lock, Ed25519 handle claim
//! verification, TOFU handle pinning, and OutcomeUnknown-safe finality logic as the Light PWA.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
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

fn write_private_file_new(path: &Path, bytes: &[u8]) -> Result<(), io::Error> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn write_wallet_file(path: &Path, encoded: &[u8], force: bool) -> Result<Option<PathBuf>, String> {
    if !force {
        return match write_private_file_new(path, encoded) {
            Ok(()) => Ok(None),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(format!(
                "wallet already exists at {} — refusing to overwrite (pass --force to back up and replace)",
                path.display()
            )),
            Err(e) => Err(format!("failed to create {}: {e}", path.display())),
        };
    }

    let parent = path
        .parent()
        .ok_or_else(|| format!("wallet path {} has no parent directory", path.display()))?;
    let mut rand_bytes = [0u8; 4];
    openssl::rand::rand_bytes(&mut rand_bytes).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let rand_hex = hex::encode(rand_bytes);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let backup_path = match fs::read(path) {
        Ok(existing) => {
            let file_name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("pay_wallet.json");
            let bak = parent.join(format!("{file_name}.bak.{ts}-{rand_hex}"));
            write_private_file_new(&bak, &existing)
                .map_err(|e| format!("failed to write wallet backup {}: {e}", bak.display()))?;
            Some(bak)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(format!(
                "failed to read existing wallet {} before backup: {e}",
                path.display()
            ));
        }
    };

    let tmp_path = parent.join(format!(
        ".pay_wallet.json.tmp.{}-{rand_hex}",
        std::process::id()
    ));
    if let Err(e) = write_private_file_new(&tmp_path, encoded) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temp wallet {}: {e}",
            tmp_path.display()
        ));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to replace wallet {}: {e}", path.display()));
    }
    Ok(backup_path)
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

enum RpcCallError {
    PreSend(String),
    PostConnect(String),
}

impl RpcCallError {
    fn into_message(self) -> String {
        match self {
            Self::PreSend(m) | Self::PostConnect(m) => m,
        }
    }
}

async fn local_rpc_call(rpc_url: &str, method: &str, param: Value) -> Result<Value, String> {
    local_rpc_call_detailed(rpc_url, method, param)
        .await
        .map_err(RpcCallError::into_message)
}

async fn local_rpc_call_detailed(
    rpc_url: &str,
    method: &str,
    param: Value,
) -> Result<Value, RpcCallError> {
    let host_port = parse_loopback_host_port(rpc_url).map_err(RpcCallError::PreSend)?;
    let body = serde_json::to_string(&json!({ "method": method, "params": [param] }))
        .map_err(|e| RpcCallError::PreSend(e.to_string()))?;
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let mut connected = false;
    let raw = tokio::time::timeout(Duration::from_secs(10), async {
        let mut stream = TcpStream::connect(&host_port).await.map_err(|e| {
            RpcCallError::PreSend(format!(
                "failed to connect to local light RPC {host_port}: {e}"
            ))
        })?;
        connected = true;
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| RpcCallError::PostConnect(format!("RPC write failed: {e}")))?;
        let mut buf = Vec::new();
        stream
            .take(512 * 1024)
            .read_to_end(&mut buf)
            .await
            .map_err(|e| RpcCallError::PostConnect(format!("RPC read failed: {e}")))?;
        Ok::<Vec<u8>, RpcCallError>(buf)
    })
    .await
    .map_err(|_| {
        let msg = format!("local light RPC {host_port} timed out after 10s");
        if connected {
            RpcCallError::PostConnect(msg)
        } else {
            RpcCallError::PreSend(msg)
        }
    })??;
    let text = String::from_utf8_lossy(&raw);
    let (head, body_str) = text.split_once("\r\n\r\n").ok_or_else(|| {
        RpcCallError::PostConnect("malformed HTTP response from local light RPC".to_owned())
    })?;
    let status_line = head.lines().next().unwrap_or("");
    if !(status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200")) {
        return Err(RpcCallError::PostConnect(format!(
            "local light RPC returned non-200 status: {status_line}"
        )));
    }
    serde_json::from_str(body_str)
        .map_err(|e| RpcCallError::PostConnect(format!("invalid JSON from local light RPC: {e}")))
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
           challenger-light pay init [--import <64-hex-seed>] [--force]\n\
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
            let mut force = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--import" if i + 1 < args.len() => {
                        import_seed = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--force" => {
                        force = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown flag: {other}")),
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
            let backup = write_wallet_file(&p, &encoded, force)?;
            let mut out = json!({
                "ok": true,
                "address": wallet.address,
                "pub_key_hex": wallet.pub_key_hex,
                "wallet_file": p.display().to_string(),
            });
            if let Some(bak) = backup {
                out["backup_file"] = json!(bak.display().to_string());
            }
            println!("{out}");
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

            // 5-6. Broadcast via local light RPC + OutcomeUnknown-safe finality polling
            submit_and_poll_payment(
                &rpc_url,
                &wallet.address,
                &recipient.handle,
                &recipient.address,
                amount_drops,
                seq,
                last_ledger_seq,
                &signed.tx_blob,
                &signed.tx_hash,
                Duration::from_secs(2),
                Duration::from_secs(120),
            )
            .await
        }
        other => Err(format!(
            "unknown pay subcommand '{other}' (run `challenger-light pay --help`)"
        )),
    }
}

#[allow(clippy::too_many_arguments)]
async fn submit_and_poll_payment(
    rpc_url: &str,
    sender_address: &str,
    recipient_handle: &str,
    recipient_address: &str,
    amount_drops: u64,
    seq: u32,
    last_ledger_seq: u32,
    tx_blob: &str,
    tx_hash: &str,
    poll_interval: Duration,
    poll_timeout: Duration,
) -> Result<(), String> {
    eprintln!("Submitting signed payment tx {tx_hash} (LastLedgerSequence #{last_ledger_seq})");
    match local_rpc_call_detailed(rpc_url, "submit", json!({ "tx_blob": tx_blob })).await {
        Ok(sub_res) => {
            if sub_res
                .pointer("/result/broadcast")
                .and_then(Value::as_bool)
                != Some(true)
            {
                return Err(format!("broadcast failed: {sub_res}"));
            }
        }
        Err(RpcCallError::PreSend(msg)) => return Err(msg),
        Err(RpcCallError::PostConnect(msg)) => {
            eprintln!(
                "OutcomeUnknown after submit for tx {tx_hash} (LastLedgerSequence #{last_ledger_seq}): {msg}; polling for finality..."
            );
        }
    }

    let poll_deadline = tokio::time::Instant::now() + poll_timeout;
    loop {
        tokio::time::sleep(poll_interval).await;
        if let Ok(tx_res) = local_rpc_call(rpc_url, "tx", json!({ "transaction": tx_hash })).await {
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
                        "to_handle": recipient_handle,
                        "destination": recipient_address,
                        "amount_xrp": format_drops(amount_drops),
                        "tx_hash": tx_hash,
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
        let tip_now = local_rpc_call(rpc_url, "ledger", json!({ "ledger_index": "validated" }))
            .await
            .ok()
            .and_then(|v| v.pointer("/result/ledger_index").and_then(Value::as_u64))
            .unwrap_or(0) as u32;
        if tip_now > last_ledger_seq || tokio::time::Instant::now() >= poll_deadline {
            let post_info = local_rpc_call(
                rpc_url,
                "account_info",
                json!({ "account": sender_address }),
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
            if verified_acct && post_lgr > last_ledger_seq && post_seq > 0 && post_seq <= seq {
                return Err(format!(
                    "payment expired before ledger #{last_ledger_seq} (verified Sequence {post_seq} unchanged — safe to retry)"
                ));
            }
            return Err(format!(
                "OutcomeUnknown: ledger passed #{last_ledger_seq} without a confirmed tx proof (tx {tx_hash}); verify balance before retrying"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    static HOME_LOCK: Mutex<()> = Mutex::new(());

    struct HomeGuard {
        prev: Option<String>,
        dir: PathBuf,
    }

    impl Drop for HomeGuard {
        fn drop(&mut self) {
            if let Some(ref prev) = self.prev {
                std::env::set_var("HOME", prev);
            } else {
                std::env::remove_var("HOME");
            }
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    // `HOME_LOCK` must cover the whole test: it serialises tests that rewrite `$HOME`, and the
    // test runs on a current-thread runtime, so the guard never moves between threads.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn pay_init_refuses_overwrite_without_force_and_backs_up_with_force() {
        let _lock = HOME_LOCK.lock().unwrap();
        let mut rand_bytes = [0u8; 8];
        openssl::rand::rand_bytes(&mut rand_bytes).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "challenger-pay-init-test-{}-{}",
            std::process::id(),
            hex::encode(rand_bytes)
        ));
        fs::create_dir_all(&dir).unwrap();
        let prev = std::env::var("HOME").ok();
        std::env::set_var("HOME", &dir);
        let _guard = HomeGuard {
            prev,
            dir: dir.clone(),
        };

        // First `pay init` creates the wallet.
        run_pay_cli(&["init".to_owned()]).await.unwrap();
        let wallet_file = dir.join(".challenger-light").join("pay_wallet.json");
        let original_bytes = fs::read(&wallet_file).unwrap();

        // Second `pay init` must fail and leave the original wallet untouched.
        let err = run_pay_cli(&["init".to_owned()]).await.unwrap_err();
        assert!(err.contains("already exists"), "unexpected err: {err}");
        assert_eq!(fs::read(&wallet_file).unwrap(), original_bytes);

        // `pay init --import <seed>` without --force must also fail and leave wallet untouched.
        let import_seed = "11".repeat(32);
        let err2 = run_pay_cli(&[
            "init".to_owned(),
            "--import".to_owned(),
            import_seed.clone(),
        ])
        .await
        .unwrap_err();
        assert!(err2.contains("already exists"), "unexpected err: {err2}");
        assert_eq!(fs::read(&wallet_file).unwrap(), original_bytes);

        // `pay init --import <seed> --force` backs up the old wallet and replaces it.
        run_pay_cli(&[
            "init".to_owned(),
            "--import".to_owned(),
            import_seed.clone(),
            "--force".to_owned(),
        ])
        .await
        .unwrap();
        let replaced: LocalPayWallet =
            serde_json::from_slice(&fs::read(&wallet_file).unwrap()).unwrap();
        assert_eq!(replaced.seed_hex, import_seed);

        let backups: Vec<PathBuf> = fs::read_dir(dir.join(".challenger-light"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("pay_wallet.json.bak."))
            })
            .collect();
        assert_eq!(backups.len(), 1);
        assert_eq!(fs::read(&backups[0]).unwrap(), original_bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&backups[0]).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[tokio::test]
    async fn pay_send_submit_drop_reports_outcome_unknown_and_polls_tx_hash() {
        let tx_hash = "AB".repeat(32);
        let tx_blob = "CD".repeat(16);

        // Case 1: Mock RPC accepts `submit`, records it, and closes without responding;
        // subsequent polls also close without responding -> must return OutcomeUnknown with tx_hash.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
        let recorded_srv = Arc::clone(&recorded);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                if let Ok(n) = sock.read(&mut buf).await {
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    recorded_srv.lock().unwrap().push(req);
                }
                // Drop connection immediately without writing any HTTP response.
            }
        });

        let rpc_url = format!("http://{addr}");
        let err = submit_and_poll_payment(
            &rpc_url,
            "rSender11111111111111111111111111",
            "alice",
            "rDest1111111111111111111111111111",
            1_000_000,
            10,
            500,
            &tx_blob,
            &tx_hash,
            Duration::from_millis(20),
            Duration::from_millis(80),
        )
        .await
        .unwrap_err();
        srv.abort();

        assert!(
            err.contains("OutcomeUnknown"),
            "expected OutcomeUnknown error, got: {err}"
        );
        assert!(err.contains(&tx_hash), "error must include tx_hash: {err}");
        assert!(
            err.contains("500"),
            "error must include LastLedgerSequence: {err}"
        );
        {
            let reqs = recorded.lock().unwrap();
            assert!(
                reqs.iter()
                    .any(|r| r.contains("\"method\":\"submit\"") && r.contains(&tx_blob)),
                "mock should have received submit request"
            );
            assert!(
                reqs.iter()
                    .any(|r| r.contains("\"method\":\"tx\"") && r.contains(&tx_hash)),
                "pay send should have polled tx after ambiguous submit error"
            );
        }

        // Case 2: Mock RPC drops `submit` without responding, then returns a locally verified
        // tesSUCCESS proof on the `tx` poll -> must succeed instead of failing.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener2.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let Ok(n) = sock.read(&mut buf).await else {
                    continue;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("\"method\":\"tx\"") {
                    let body = json!({
                        "result": {
                            "validated": true,
                            "ledger_index": 495,
                            "challenger_proof": { "verified_locally": true },
                            "meta": { "TransactionResult": "tesSUCCESS" }
                        }
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
                // For `submit`, drop without responding.
            }
        });

        let rpc_url2 = format!("http://{addr2}");
        submit_and_poll_payment(
            &rpc_url2,
            "rSender11111111111111111111111111",
            "alice",
            "rDest1111111111111111111111111111",
            1_000_000,
            10,
            500,
            &tx_blob,
            &tx_hash,
            Duration::from_millis(20),
            Duration::from_millis(200),
        )
        .await
        .expect("polling should confirm tx after dropped submit response");
        srv2.abort();
    }
}
